package scan

import (
	"context"
	"iter"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/targets"
)

// defaultLocalPauses are the waits before each new try of the attempts this
// machine could not make. A shortage of local ports clears as closed
// connections leave the TIME-WAIT state, which lasts twice the maximum
// segment lifetime (RFC 9293 section 3.6.1), 30 seconds or more on common
// systems; the waits add up to about that.
var defaultLocalPauses = []time.Duration{
	time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
}

// identJob is an open port waiting to be identified.
type identJob struct {
	job job
	// conn is the connection that found the port open, kept for the first
	// probe when a worker was free to take the job at once; nil otherwise.
	conn net.Conn
}

// run is one scan in progress.
type run struct {
	ctx   context.Context
	s     *Scanner
	ports []int
	// indexOf gives each scanned port's position in ports.
	indexOf map[int]int
	emit    func(output.Record)
	ident   *Identifier
	hosts   []*hostState
	// slots bounds the connection attempts in flight.
	slots chan struct{}
	// idents queues open ports for identification; identsDone waits for it.
	idents     *workQueue[identJob]
	identsDone func()
	reverse    *reverser
	// localMu guards local, the attempts this machine could not make.
	localMu sync.Mutex
	local   []job
}

// newRun prepares a scan of ports on tgts.
func newRun(ctx context.Context, s *Scanner, tgts []targets.Target, portList []int, emit func(output.Record)) *run {
	r := &run{
		ctx: ctx, s: s, ports: portList, emit: emit, ident: s.identifier(),
		indexOf: make(map[int]int, len(portList)),
		slots:   make(chan struct{}, s.cfg.Concurrency),
		idents:  newWorkQueue[identJob](),
	}
	for i, p := range portList {
		r.indexOf[p] = i
	}
	r.hosts = make([]*hostState, len(tgts))
	for i, t := range tgts {
		r.hosts[i] = newHostState(t, len(portList))
	}
	s.done.Store(0)
	s.total.Store(int64(len(tgts)) * int64(len(portList)))
	s.localFailures.Store(0)
	s.localRetries.Store(0)
	return r
}

// scan works through the hosts group by group, then waits for the
// identifications and reverse lookups still running.
func (r *run) scan() {
	r.identsDone = r.idents.serve(r.s.cfg.IdentifyConcurrency, r.identify)
	r.reverse = newReverser(r)
	for group := range slices.Chunk(r.hosts, r.s.cfg.HostGroup) {
		if r.ctx.Err() != nil {
			break
		}
		r.scanGroup(group)
	}
	r.idents.close()
	r.identsDone()
	r.reverse.finish()
}

// scanGroup discovers which hosts of a group are up, scans their ports and
// retries the ports that gave no answer.
func (r *run) scanGroup(group []*hostState) {
	cfg := r.s.cfg
	if cfg.Reverse == ReverseAll {
		for _, h := range group {
			r.reverse.request(h)
		}
	}
	live := group
	discovered := r.discovering()
	if discovered {
		live = r.discover(group)
	}
	if cfg.DiscoveryOnly {
		return
	}
	r.pass(r.firstJobs(live))
	for round := 1; round <= cfg.MaxRetries && r.ctx.Err() == nil; round++ {
		if !r.retry(live, round) {
			break
		}
	}
	if !discovered && cfg.Discover {
		// Discovery was left out because the scan itself tries no more
		// ports than discovery would. Its connections made the system
		// resolve each host on an attached network all the same, so what
		// it learned is read now.
		r.sweepLocal(live)
	}
	r.closeGroup(live)
}

// firstJobs yields the first attempt for every port of every live host,
// ports in the outer loop so consecutive connections go to different hosts.
// Ports that discovery already settled are left out.
func (r *run) firstJobs(live []*hostState) iter.Seq[job] {
	return func(yield func(job) bool) {
		for index, port := range r.ports {
			for _, h := range live {
				if h.isDecided(index) {
					continue
				}
				if !yield(job{target: h.target, port: port, host: h, index: index}) {
					return
				}
			}
		}
	}
}

// pass runs a set of attempts to the end. Attempts this machine could not
// make (it ran short of sockets or local ports) are made again after a
// wait, a few times over, before their ports are left untested.
func (r *run) pass(jobs iter.Seq[job]) {
	r.feed(jobs)
	for _, pause := range r.s.localPauses {
		again := r.takeLocal()
		if len(again) == 0 {
			return
		}
		r.s.localRetries.Add(int64(len(again)))
		r.s.logf(LogInfo, "This machine ran short of sockets or local ports: waiting %s before making %d connection(s) again", pause, len(again))
		select {
		case <-time.After(pause):
		case <-r.ctx.Done():
			return
		}
		r.feed(slices.Values(again))
	}
	for _, j := range r.takeLocal() {
		r.abandon(j)
	}
}

// feed starts each attempt in its own goroutine, as fast as the limiter
// and the number of free slots allow, and returns when all have finished.
func (r *run) feed(jobs iter.Seq[job]) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for j := range jobs {
		if !r.admit(j) {
			continue
		}
		select {
		case r.slots <- struct{}{}:
		case <-r.ctx.Done():
			return
		}
		if r.s.limiter.wait(r.ctx) != nil {
			<-r.slots
			return
		}
		wg.Go(func() {
			defer func() { <-r.slots }()
			r.attempt(j)
		})
	}
}

// admit reports whether the host's time limit still allows the attempt. A
// port skipped for the limit is left untested.
func (r *run) admit(j job) bool {
	ok, first := j.host.admit(time.Now(), r.s.cfg.HostTimeout)
	if ok {
		return true
	}
	if first {
		r.s.logf(LogInfo, "Host %s: time limit of %s reached, its remaining ports are left untested", j.host.ip, r.s.cfg.HostTimeout)
	}
	if !j.discovery {
		r.s.done.Add(1)
	}
	return false
}

// attempt makes one connection attempt and acts on how it ended.
func (r *run) attempt(j job) {
	res := r.s.connect(r.ctx, j)
	h := j.host
	switch {
	case res.aborted:
		return
	case res.local:
		r.postponeLocal(j)
		return
	}
	if r.s.wants(LogDebug) {
		r.s.logf(LogDebug, "%s port %d: %s (%s) after %s", h.ip, j.port, stateName(res.state), res.reason, res.latency.Round(time.Microsecond))
	}
	if res.fromHost() {
		r.hostAnswered(j, res)
	}
	if j.index == notListed {
		if res.conn != nil {
			_ = res.conn.Close()
		}
		return
	}
	switch {
	case res.state == stateOpen:
		r.settle(j, stateOpen, res.reason)
		r.found(j, res.conn)
	case res.fromHost():
		r.settle(j, stateClosed, res.reason)
	case j.discovery:
		// Silence on a discovery attempt settles nothing: if the host turns
		// out to be up, the port gets its own first attempt.
	case res.reason == output.ReasonNoAnswer && j.round < r.s.cfg.MaxRetries:
		h.postpone(j.index)
	default:
		r.settle(j, stateFiltered, res.reason)
	}
}

// hostAnswered records a reply from the host itself. The first one makes
// the host up, which is reported and, when asked for, starts its reverse
// lookup.
func (r *run) hostAnswered(j job, res outcome) {
	if !j.host.answered(res.latency, j.round > 0) {
		return
	}
	r.s.logf(LogInfo, "Host %s is up: port %d %s", j.host.ip, j.port, answerWord(res.state))
	if r.s.cfg.Reverse == ReverseUp {
		r.reverse.request(j.host)
	}
}

// answerWord says how a host answered, for a message.
func answerWord(state portState) string {
	if state == stateOpen {
		return "accepted the connection"
	}
	return "refused the connection"
}

// stateName is the word a port state is reported with.
func stateName(state portState) string {
	switch state {
	case stateOpen:
		return output.StateOpen
	case stateClosed:
		return output.StateClosed
	default:
		return output.StateFiltered
	}
}

// settle counts a port in its final state and, for a closed or filtered
// port the operator asked to see, emits its record. A discovery attempt
// that settles a port spares the port its first attempt.
func (r *run) settle(j job, state portState, reason string) {
	h := j.host
	h.settle(state)
	r.s.done.Add(1)
	if j.discovery {
		h.decide(j.index)
	}
	wanted := (state == stateClosed && r.s.cfg.ReportClosed) || (state == stateFiltered && r.s.cfg.ReportFiltered)
	if !wanted {
		return
	}
	r.emit(output.Record{
		Host:         hostLabel(j.target),
		IP:           h.ip,
		Port:         j.port,
		Protocol:     output.ProtocolTCP,
		State:        stateName(state),
		Service:      output.ServiceUnknown,
		Reason:       reason,
		ServiceGuess: registeredGuess(j.port),
	})
}

// hostLabel is the name the operator gave for a target, or its address.
func hostLabel(t targets.Target) string {
	if t.Name != "" {
		return t.Name
	}
	return t.Addr.String()
}

// found hands an open port on: straight to its record when identification
// is off, to the identification queue otherwise. The connection that found
// the port open is kept for the first probe only when a worker can take
// the port at once; a connection is never left idle in a queue.
func (r *run) found(j job, conn net.Conn) {
	r.s.logf(LogInfo, "Discovered open port %d/tcp on %s", j.port, j.host.ip)
	if r.ident == nil {
		_ = conn.Close()
		r.emit(r.s.describe(r.ctx, nil, j))
		return
	}
	r.idents.push(func(immediate bool) identJob {
		if !immediate {
			_ = conn.Close()
			return identJob{job: j}
		}
		return identJob{job: j, conn: conn}
	})
}

// identify names the service on one open port and emits its record. The
// host's time limit applies to identification as it does to scanning.
func (r *run) identify(ij identJob) {
	j := ij.job
	if ij.conn != nil {
		address := net.JoinHostPort(j.target.Addr.String(), strconv.Itoa(j.port))
		r.s.parked.put(address, ij.conn)
		defer r.s.parked.drop(address)
	}
	ctx, cancel := j.host.context(r.ctx)
	defer cancel()
	rec := r.s.describe(ctx, r.ident, j)
	j.host.addOS(rec.OS)
	r.emit(rec)
}

// postponeLocal sets aside an attempt this machine could not make, to be
// made again later in the pass.
func (r *run) postponeLocal(j job) {
	r.localMu.Lock()
	r.local = append(r.local, j)
	r.localMu.Unlock()
}

// takeLocal returns the attempts set aside and clears the list.
func (r *run) takeLocal() []job {
	r.localMu.Lock()
	defer r.localMu.Unlock()
	again := r.local
	r.local = nil
	return again
}

// abandon gives up on an attempt this machine never managed to make. The
// port stays untested: reporting it as filtered would blame the target for
// a shortage on our side.
func (r *run) abandon(j job) {
	if j.discovery || j.index == notListed {
		return
	}
	r.s.done.Add(1)
	r.s.localFailures.Add(1)
}

// closeGroup reports each scanned host's totals.
func (r *run) closeGroup(live []*hostState) {
	for _, h := range live {
		d := h.detail()
		r.s.logf(LogDetail, "Host %s done: %d open, %d closed, %d filtered, %d untested", h.ip, d.Open, d.Closed, d.Filtered, h.untested())
	}
}

// stats gathers the totals and the per-host details once the scan is over.
func (r *run) stats(elapsed time.Duration) output.Stats {
	st := output.Stats{Hosts: len(r.hosts), Ports: len(r.ports), Elapsed: elapsed}
	st.HostDetails = make([]output.Host, len(r.hosts))
	for i, h := range r.hosts {
		d := h.detail()
		st.HostDetails[i] = d
		st.Open += d.Open
		st.Closed += d.Closed
		st.Filtered += d.Filtered
	}
	return st
}
