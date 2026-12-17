package scan

import (
	"context"
	"fmt"
	"iter"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/probe"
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
	// probe when a worker was free to take the job at once; nil otherwise,
	// and always nil after a half-open scan, which opens no connection.
	conn net.Conn
	// reason is what showed the port to be open.
	reason string
	// answer is what a UDP port answered to the request that found it
	// open; nil for a TCP port.
	answer *probe.Response
}

// run is one scan in progress.
type run struct {
	ctx context.Context
	s   *Scanner
	// ports holds the scan's ports: the TCP ports, then the UDP ports,
	// the SCTP ports and the IP protocol numbers. udpFrom is the position
	// of the first UDP port, which is the number of TCP ports; sctpFrom
	// and protocolsFrom are those of the first SCTP port and protocol.
	ports                            []int
	udpFrom, sctpFrom, protocolsFrom int
	// indexOf gives each scanned TCP port's position in ports.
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
	// waitAdapts says whether the wait for any port of the scan adapts to
	// its host, which is when the report carries what each host's answers
	// taught (see hostState.answerWait).
	waitAdapts bool
	// localMu guards local, the attempts this machine could not make.
	localMu sync.Mutex
	local   []job
}

// newRun prepares a scan of the listed ports on tgts.
func newRun(ctx context.Context, s *Scanner, tgts []targets.Target, lists PortLists, emit func(output.Record)) *run {
	portList := slices.Concat(lists.TCP, lists.UDP, lists.SCTP, lists.Protocols)
	r := &run{
		ctx: ctx, s: s, ports: portList, emit: emit, ident: s.identifier(),
		udpFrom: len(lists.TCP), sctpFrom: len(lists.TCP) + len(lists.UDP), protocolsFrom: len(lists.TCP) + len(lists.UDP) + len(lists.SCTP),
		indexOf: make(map[int]int, len(lists.TCP)),
		slots:   make(chan struct{}, s.cfg.Concurrency),
		idents:  newWorkQueue[identJob](),
	}
	for i, p := range lists.TCP {
		r.indexOf[p] = i
	}
	// The wait for a UDP port adapts only where that for a TCP port does, so
	// a scan with TCP ports, or with none at all, asks about the TCP ports.
	r.waitAdapts = s.adapts(len(lists.TCP) == 0 && len(lists.UDP) > 0)
	r.hosts = make([]*hostState, len(tgts))
	for i, t := range tgts {
		r.hosts[i] = newHostState(t, len(portList))
		r.hosts[i].udpScanned = len(lists.UDP) > 0
		r.hosts[i].sctpScanned = len(lists.SCTP) > 0
		r.hosts[i].protocolsScanned = len(lists.Protocols) > 0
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
		// A run that scans no port still traces the route to each host
		// discovery found, by what the host answered (routeProbeFor).
		r.traceRoutes(live)
		r.markScanned(group)
		return
	}
	r.pass(r.firstJobs(live))
	throttled := r.closeUDPRound(live)
	for round := 1; round <= cfg.MaxRetries && r.ctx.Err() == nil; round++ {
		if !r.retry(live, round) {
			break
		}
		throttled = r.closeUDPRound(live)
	}
	throttled = r.askAfterRest(live, throttled)
	r.retryThrottled(throttled)
	r.repayShortWaits(live)
	r.askOffPort(live)
	r.settleSilent(live)
	r.listHeld(live)
	r.traceRoutes(live)
	if !discovered && cfg.Discover {
		// Discovery was left out because the scan itself tries no more
		// ports than discovery would. Its connections made the system
		// resolve each host on an attached network all the same, so what
		// it learned is read now.
		r.sweepLocal(live)
	}
	// Marked before the totals are reported, so that a scan stopped the
	// moment it says it is done with a host has that host as finished.
	r.markScanned(group)
	r.closeGroup(live)
}

// markScanned records that the scan was done with every host of a group,
// unless it was stopped on the way: a host of a group that was cut short
// stays unfinished, which is what a later run continues from (see
// output.Host.Unfinished).
func (r *run) markScanned(group []*hostState) {
	if r.ctx.Err() != nil {
		return
	}
	for _, h := range group {
		h.markScanned()
	}
}

// firstJobs yields the first attempt for every port of every live host,
// ports in the outer loop so consecutive connections go to different hosts.
// Ports that discovery already settled are left out.
func (r *run) firstJobs(live []*hostState) iter.Seq[job] {
	return func(yield func(job) bool) {
		for index := range r.ports {
			for _, h := range live {
				if h.isDecided(index) {
					continue
				}
				if !yield(r.jobAt(h, index, 0)) {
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
		r.s.logf(LogInfo, "This machine ran short of sockets or local ports: waiting %s before making %d %s again", pause, len(again), r.s.attemptsWord())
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

// attemptsWord names what the scan makes of each port, for a message.
func (s *Scanner) attemptsWord() string {
	if s.raw != nil {
		return "probe(s)"
	}
	return "connection(s)"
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

// jobAt returns the attempt, in the given round, for the port at index of
// the scan's port list on one host.
func (r *run) jobAt(h *hostState, index, round int) job {
	kind := kindTCP
	switch {
	case index >= r.protocolsFrom:
		kind = kindProtocol
	case index >= r.sctpFrom:
		kind = kindSCTP
	case index >= r.udpFrom:
		kind = kindUDP
	}
	return job{target: h.target, port: r.ports[index], host: h, index: index, round: round, kind: kind, udp: kind == kindUDP}
}

// attempt makes one attempt on a port and acts on how it ended.
func (r *run) attempt(j job) {
	switch {
	case j.probe != nil:
		r.attemptProbe(j)
		return
	case j.udp:
		r.attemptUDP(j)
		return
	case j.paced() && !j.host.waitUDPTurn(r.ctx):
		// An IP protocol is paced like a datagram: a host reports a
		// protocol it does not speak with an ICMP error, under the same
		// limit (udp_pace.go).
		return
	}
	sent := time.Now()
	res := r.s.try(r.ctx, j)
	h := j.host
	switch {
	case res.aborted:
		return
	case res.local:
		r.postponeLocal(j)
		return
	case res.unsent:
		r.s.logf(LogDebug, "%s %s %d: this machine could not send the probe, so it is left untested", h.ip, kindWord(j.kind), j.port)
		r.abandon(j)
		return
	}
	if r.s.wants(LogDebug) {
		r.s.logf(LogDebug, "%s %s %d: %s (%s) after %s%s", h.ip, kindWord(j.kind), j.port, stateName(res.state), res.reason, res.latency.Round(time.Microsecond), r.s.waitNote(res, j.paced()))
	}
	if res.fromHost() {
		if j.discovery {
			h.noteFound(r.s.discoveryMethod(), res.reason, j.port)
		}
		r.hostAnswered(j, res)
	}
	if j.index == notListed {
		if res.conn != nil {
			_ = res.conn.Close()
		}
		return
	}
	switch {
	case j.discovery && !r.s.discoverySettles():
		// A discovery attempt made another way than the scan tries its
		// ports settles nothing: the port is still to be asked the scan's
		// own question.
	case res.state == stateOpen:
		r.settle(j, stateOpen, res.reason)
		r.found(j, res.conn, res.reason)
	case j.discovery && !res.fromHost():
		// Silence on a discovery attempt settles nothing: if the host turns
		// out to be up, the port gets its own first attempt.
	case res.reason == output.ReasonNoAnswer && (j.round < r.s.cfg.MaxRetries || j.paced()):
		// A silent IP protocol, like a silent UDP port, is settled only
		// when the group ends: its host may be holding its errors back.
		full := res.waitedFull(r.s.cfg.ConnectTimeout)
		h.noteSilence(j.index, 0, full)
		if j.paced() {
			h.noteSilentTry(j.index, full, sent, res.wait, r.s.udpRest)
		}
		h.postpone(j.index)
	default:
		if j.paced() && res.icmpReport {
			// An ICMP report about a protocol, under the same limit
			// as a UDP port's (udp_pace.go).
			h.noteICMPReport(j.index, j.round, res.latency)
		}
		r.settle(j, res.state, res.reason)
	}
}

// discoverySettles reports whether what host discovery by TCP port learns
// of a port is that port's result: when discovery asks the same question
// as the scan, a SYN under the half-open scan, a connection under the scan
// by connection with no packet transport open.
func (s *Scanner) discoverySettles() bool {
	return s.cfg.Technique == TechniqueSYN || s.cfg.Technique == TechniqueConnect && s.raw == nil
}

// discoveryMethod names how host discovery asks a TCP port, for the
// report: a SYN when the run opened the packet transport, a connection
// otherwise.
func (s *Scanner) discoveryMethod() string {
	if s.raw != nil {
		return output.FoundSYN
	}
	return output.FoundConnection
}

// kindWord names what a port of a kind is, for a message: "port", or
// "protocol" for an IP protocol number.
func kindWord(kind portKind) string {
	if kind == kindProtocol {
		return "protocol"
	}
	return "port"
}

// silentState is the state a port of a job is settled in when it stayed
// silent on every try: open|filtered where an open port may stay silent
// (a UDP port, an IP protocol, a TCP port under the FIN-ACK scan) and
// filtered everywhere else.
func (r *run) silentState(j job) portState {
	if j.kind == kindUDP || j.kind == kindProtocol || j.kind == kindTCP && r.s.cfg.Technique == TechniqueMaimon {
		return stateOpenFiltered
	}
	return stateFiltered
}

// hostAnswered records a reply from the host itself. The first one makes
// the host up, which is reported and, when asked for, starts its reverse
// lookup.
func (r *run) hostAnswered(j job, res outcome) {
	if !j.host.answered(res.latency, j.round > 0 && !j.repay) {
		return
	}
	r.s.logf(LogInfo, "Host %s is up: port %d %s", j.host.ip, j.port, answerWord(res.reason))
	if r.s.cfg.Reverse == ReverseUp {
		r.reverse.request(j.host)
	}
}

// answerWord says how a host answered, for a message, from the reason of
// the outcome that showed it to be up: a connection, a half-open probe or
// a datagram.
func answerWord(reason string) string {
	switch reason {
	case output.ReasonUDPResponse:
		return "answered a datagram"
	case output.ReasonPortUnreachable:
		return "was reported closed by the host"
	case output.ReasonConnected:
		return "accepted the connection"
	case output.ReasonSynAck:
		return "answered the SYN with a SYN-ACK"
	case output.ReasonReset:
		return "answered the SYN with a reset"
	case output.ReasonInitAck:
		return "answered the INIT with an INIT-ACK"
	case output.ReasonAbort:
		return "answered the INIT with an ABORT"
	case output.ReasonProtocolResponse:
		return "answered in its own protocol"
	case output.ReasonProtocolUnreachable:
		return "was reported unreachable by the host"
	default:
		return "refused the connection"
	}
}

// stateName is the word a port state is reported with.
func stateName(state portState) string {
	switch state {
	case stateOpen:
		return output.StateOpen
	case stateClosed:
		return output.StateClosed
	case stateOpenFiltered:
		return output.StateOpenFiltered
	case stateUnfiltered:
		return output.StateUnfiltered
	default:
		return output.StateFiltered
	}
}

// transportOf is the word a job's transport is reported with.
func transportOf(j job) string {
	switch j.kind {
	case kindUDP:
		return output.ProtocolUDP
	case kindSCTP:
		return output.ProtocolSCTP
	case kindProtocol:
		return output.ProtocolIP
	}
	return output.ProtocolTCP
}

// settle counts a port in its final state and, for a closed or filtered
// port the operator asked to see, emits its record. A discovery attempt
// that settles a port spares the port its first attempt. A UDP port that
// gave no answer is settled by settleSilent, which decides whether it is
// listed.
//
// An unfiltered port is listed with the closed ones, since the host
// answered for it, and a TCP port or an IP protocol left open|filtered with
// the filtered ones. In a scan that maps a filter (mapsFilters), a port not
// asked for is held, and the few that stand out are listed at the end (see
// listHeld).
func (r *run) settle(j job, state portState, reason string) {
	h := j.host
	h.settle(state, j.kind)
	h.noteLead(j.kind, j.port, state, reason, r.s.cfg.Technique.segment())
	if state == stateFiltered && reason != output.ReasonNoAnswer && reason != "" {
		h.noteRejected(transportOf(j), reason)
	}
	r.s.done.Add(1)
	if j.discovery {
		h.decide(j.index)
	}
	answered := state == stateClosed || state == stateUnfiltered
	silent := state == stateFiltered || state == stateOpenFiltered && !j.udp
	wanted := answered && r.s.cfg.ReportClosed || silent && r.s.cfg.ReportFiltered
	switch {
	case wanted:
		r.emitUnopened(j, state, reason)
	case state != stateOpen && r.mapsFilters(j):
		// An open port is listed when it is found, never held.
		h.hold(j.kind, heldPort{index: j.index, state: state, reason: reason})
	}
}

// emitUnopened emits the record of a port that is not open.
func (r *run) emitUnopened(j job, state portState, reason string) {
	r.emit(output.Record{
		Host:         hostLabel(j.target),
		IP:           j.host.ip,
		Port:         j.port,
		Protocol:     transportOf(j),
		State:        stateName(state),
		Service:      serviceOf(j),
		Reason:       reason,
		ServiceGuess: guessFor(j),
	})
}

// guessFor is the service a job's port is registered for, by transport;
// an IP protocol has no guess, since its record names the protocol itself.
func guessFor(j job) string {
	switch j.kind {
	case kindUDP:
		return registeredUDPGuess(j.port)
	case kindSCTP:
		return ports.SCTPName(j.port)
	case kindProtocol:
		return ""
	}
	return registeredGuess(j.port)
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
//
// A half-open scan found the port open without a connection, so conn is
// nil and identification opens its own, as it does for a port that waited
// in the queue.
func (r *run) found(j job, conn net.Conn, reason string) {
	if j.kind == kindSCTP || j.kind == kindProtocol {
		r.foundUnidentified(j, reason)
		return
	}
	r.s.logf(LogInfo, "Discovered open port %d/tcp on %s", j.port, j.host.ip)
	if r.ident == nil {
		closeIfOpen(conn)
		rec, _ := r.s.describe(r.ctx, nil, j, reason)
		r.emit(rec)
		return
	}
	r.idents.push(func(immediate bool) identJob {
		if !immediate {
			closeIfOpen(conn)
			return identJob{job: j, reason: reason}
		}
		return identJob{job: j, conn: conn, reason: reason}
	})
}

// foundUnidentified emits the record of an open SCTP port or IP protocol,
// which identification does not follow: it speaks over TCP and UDP. An IP
// protocol's record names the protocol, by its keyword in the IANA
// registry; an SCTP port's carries the guess its number gives.
func (r *run) foundUnidentified(j job, reason string) {
	r.s.logf(LogInfo, "Discovered open %s %d/%s on %s", kindWord(j.kind), j.port, transportOf(j), j.host.ip)
	rec := output.Record{
		Host: hostLabel(j.target), IP: j.host.ip, Port: j.port, Protocol: transportOf(j),
		State: output.StateOpen, Service: output.ServiceUnknown, Reason: reason, ServiceGuess: guessFor(j),
	}
	if j.kind == kindProtocol {
		rec.Service = protocolService(j.port)
	}
	r.emit(rec)
}

// closeIfOpen closes the connection that found a port open, when there is
// one.
func closeIfOpen(conn net.Conn) {
	if conn != nil {
		_ = conn.Close()
	}
}

// identify names the service on one open port and emits its record. The
// host's time limit applies to identification as it does to scanning.
func (r *run) identify(ij identJob) {
	j := ij.job
	if j.udp {
		r.identifyUDP(ij)
		return
	}
	if ij.conn != nil {
		address := net.JoinHostPort(j.target.Addr.String(), strconv.Itoa(j.port))
		r.s.parked.put(address, ij.conn)
		defer r.s.parked.drop(address)
	}
	ctx, cancel := j.host.context(r.ctx)
	defer cancel()
	rec, hp := r.s.describe(ctx, r.ident, j, ij.reason)
	if r.ctx.Err() != nil {
		// The scan was stopped while this port was being identified, so
		// what was learnt of it may be less than the service would say.
		j.host.markCut()
	}
	j.host.addOS(rec.OS)
	j.host.addHoneypotPort(hp)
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

// laneTotals says how many ports of a host ended in each state, transport
// by transport: "TCP 2 open, 3 closed", then UDP, SCTP and the IP
// protocols where the scan tried them. A state no port ended in is left
// out, and a transport the scan did not try is not named. tcp says whether
// the scan tried TCP ports.
func laneTotals(d output.Host, tcp bool) string {
	tcpCounts := output.PortCounts{Open: d.Open, Closed: d.Closed, Filtered: d.Filtered, OpenFiltered: d.OpenFiltered, Unfiltered: d.Unfiltered}
	var lanes []string
	add := func(name string, c *output.PortCounts) {
		if c == nil {
			return
		}
		var parts []string
		for _, state := range []struct {
			n    int
			word string
		}{{c.Open, output.StateOpen}, {c.Closed, output.StateClosed}, {c.Filtered, output.StateFiltered},
			{c.OpenFiltered, output.StateOpenFiltered}, {c.Unfiltered, output.StateUnfiltered}} {
			if state.n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", state.n, state.word))
			}
		}
		if len(parts) == 0 {
			parts = []string{"none settled"}
		}
		lanes = append(lanes, name+" "+strings.Join(parts, ", "))
	}
	if tcp {
		add("TCP", &tcpCounts)
	}
	add("UDP", d.UDP)
	add("SCTP", d.SCTP)
	add("IP protocols", d.Protocols)
	return strings.Join(lanes, "; ")
}

// closeGroup reports each scanned host's totals.
func (r *run) closeGroup(live []*hostState) {
	for _, h := range live {
		d := h.detail(r.s.cfg, r.waitAdapts)
		r.s.logf(LogDetail, "Host %s done: %s; %d untested", h.ip, laneTotals(d, r.udpFrom > 0), h.untested())
		if w := d.Wait; w != nil {
			r.s.logf(LogDetail, "Host %s: a port is now waited for %s (smoothed round trip %s, variance %s, from %d answer(s))",
				h.ip, msText(w.TimeoutMS), msText(w.SmoothedMS), msText(w.VarianceMS), w.Samples)
		}
	}
}

// stats gathers the totals and the per-host details once the scan is over.
func (r *run) stats(elapsed time.Duration) output.Stats {
	st := output.Stats{
		Hosts: len(r.hosts), Ports: r.udpFrom, UDPPorts: r.sctpFrom - r.udpFrom, SCTPPorts: r.protocolsFrom - r.sctpFrom,
		Protocols: len(r.ports) - r.protocolsFrom, Elapsed: elapsed,
	}
	st.HostDetails = make([]output.Host, len(r.hosts))
	for i, h := range r.hosts {
		d := h.detail(r.s.cfg, r.waitAdapts)
		st.HostDetails[i] = d
		st.Open += d.Open
		st.Closed += d.Closed
		st.Filtered += d.Filtered
		st.Unfiltered += d.Unfiltered
		st.OpenFiltered += d.OpenFiltered
		if d.UDP != nil {
			st.UDP.Add(*d.UDP)
		}
		if d.SCTP != nil {
			st.SCTP.Add(*d.SCTP)
		}
		if d.Protocols != nil {
			st.ProtocolCounts.Add(*d.Protocols)
		}
	}
	return st
}

// msText writes a number of milliseconds as a length of time, for a
// message.
func msText(ms float64) string {
	return time.Duration(ms * float64(time.Millisecond)).String()
}
