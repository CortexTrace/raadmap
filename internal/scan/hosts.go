package scan

import (
	"context"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/honeypot"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/targets"
)

// Limits on what is kept per host.
const (
	// latencySamples is how many answered attempts a host keeps for its
	// median latency. Past that number each new answer replaces a random
	// earlier one, so the sample stays spread over the whole scan.
	latencySamples = 128
	// bitsPerWord is the size of one word of a bitset.
	bitsPerWord = 64
	// latencyDecimals is the precision of the reported latency, in decimal
	// places of a millisecond.
	latencyDecimals = 3
)

// bitset is a set of small integers: positions in the scan's port list.
type bitset []uint64

// newBitset returns an empty set able to hold the integers below n.
func newBitset(n int) bitset {
	return make(bitset, (n+bitsPerWord-1)/bitsPerWord)
}

// set adds i.
func (b bitset) set(i int) { b[i/bitsPerWord] |= 1 << (i % bitsPerWord) }

// has reports whether i is in the set.
func (b bitset) has(i int) bool {
	return len(b) > 0 && b[i/bitsPerWord]&(1<<(i%bitsPerWord)) != 0
}

// drain returns the members in ascending order and empties the set.
func (b bitset) drain() []int {
	var out []int
	for w, word := range b {
		for bit := 0; word != 0; bit, word = bit+1, word>>1 {
			if word&1 != 0 {
				out = append(out, w*bitsPerWord+bit)
			}
		}
		b[w] = 0
	}
	return out
}

// hostState is everything the scan tracks about one target address.
type hostState struct {
	target targets.Target
	// ip is the address as text.
	ip string
	// portCount is the size of the scan's port list.
	portCount int

	mu sync.Mutex
	// up is set once the host accepts or refuses a connection.
	up bool
	// down is set when discovery drew no answer; a down host is not scanned.
	down bool
	// open, closed and filtered count the TCP ports settled in each state;
	// unfiltered and openFiltered those of the two states only a packet
	// technique gives a TCP port.
	open, closed, filtered   int
	unfiltered, openFiltered int
	// sctp and protocols count the SCTP ports and IP protocols settled in
	// each state, when the scan tries them (sctpScanned, protocolsScanned).
	sctpScanned, protocolsScanned bool
	sctp, protocols               output.PortCounts
	// rejected counts, by transport and reason, the ports filtered by a
	// report from the network rather than by silence (output.Host.Rejected).
	rejected map[string]map[string]int
	// leads are what the host answered during the scan, kept so that its
	// route is traced with a probe it is known to answer (routeProbeFor).
	leads routeLeads
	// foundBy and foundReason are the method of host discovery whose
	// answer first showed the host up, and that answer (output.Host);
	// foundPort is the port it was sent to, zero for a method without
	// ports. A route may be traced with it.
	foundBy, foundReason string
	foundPort            int
	// route is the traced route to the host, once traced.
	route *output.Route
	// udpScanned says the scan tries UDP ports; udp counts those settled
	// in each state, and pace spaces the datagrams sent to the host.
	udpScanned bool
	udp        output.PortCounts
	pace       udpPace
	// samples holds latencies of answered attempts; seen counts them all.
	samples []time.Duration
	seen    int
	// osTally counts the operating systems this host's services stated.
	osTally map[string]int
	// honeypotPorts holds what the honeypot assessment reads of each open
	// port (honeypot.go).
	honeypotPorts []honeypot.Port
	// pending holds the ports that gave no answer and await a retry.
	pending bitset
	// shortSilent and fullSilent hold, for each request a port is sent (by
	// its position among the requests written for the port; a TCP port has
	// the one), the ports that drew nothing to it on a shortened wait and
	// on the whole ceiling. A port in the first and not in the second is
	// owed a try of that request that waits the ceiling (see owedRequest).
	shortSilent, fullSilent []bitset
	// decided holds the ports discovery already settled.
	decided bitset
	// held keeps the settled ports of a scan that maps a filter that were
	// not listed, for listHeld to pick the few that stand out.
	held map[heldKey]*heldGroup
	// names are the reverse names found; lookedUp is set when the lookup
	// has been started.
	names    []string
	lookedUp bool
	// deadline is when the host's time limit runs out; zero for no limit.
	// begun is set at the host's first attempt.
	begun    bool
	deadline time.Time
	// timedOut is set once an attempt was skipped for the time limit.
	timedOut bool
	// retryAnswered is set when a retried port answers in the current round;
	// an answer to a try that repays a shortened wait (job.repay) does not
	// set it.
	retryAnswered bool
	// neighbour is what local network discovery learned of the host, when
	// it is on a network this machine is attached to.
	neighbour *output.Neighbour
	// withoutTable is set when the sweep of local network discovery that
	// looked for the host could not read the neighbour table.
	withoutTable bool
	// rtt learns how quickly the host answers, for the adaptive wait.
	rtt rttEstimator
	// scanned is set when the scan was done with the host's group before
	// it was stopped; cut is set when the identification of one of its
	// open ports was still under way when the scan was stopped.
	scanned, cut bool
}

// newHostState returns the record for one target.
func newHostState(t targets.Target, portCount int) *hostState {
	return &hostState{target: t, ip: t.Addr.String(), portCount: portCount}
}

// admit starts the host's clock at its first attempt and reports whether
// its time limit still allows another attempt. first is true the one time
// the limit is found to have run out.
func (h *hostState) admit(now time.Time, limit time.Duration) (ok, first bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.begun {
		h.begun = true
		if limit > 0 {
			h.deadline = now.Add(limit)
		}
	}
	if h.deadline.IsZero() || now.Before(h.deadline) {
		return true, false
	}
	first = !h.timedOut
	h.timedOut = true
	return false, first
}

// context returns a context that ends with parent or at the host's time
// limit, whichever comes first.
func (h *hostState) context(parent context.Context) (context.Context, context.CancelFunc) {
	h.mu.Lock()
	deadline := h.deadline
	h.mu.Unlock()
	if deadline.IsZero() {
		return context.WithCancel(parent)
	}
	return context.WithDeadline(parent, deadline)
}

// answered records a reply from the host itself and reports whether it is
// the first, which is the moment the host becomes up.
func (h *hostState) answered(latency time.Duration, retried bool) (first bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seen++
	if len(h.samples) < latencySamples {
		h.samples = append(h.samples, latency)
	} else if i := rand.IntN(h.seen); i < latencySamples {
		h.samples[i] = latency
	}
	h.rtt.observe(latency)
	if retried {
		h.retryAnswered = true
	}
	if h.up {
		return false
	}
	h.up = true
	return true
}

// found records an answer to local network discovery, with the time it
// took when that could be measured, and reports whether it is the host's
// first answer of any kind, which is the moment the host becomes up.
func (h *hostState) found(latency time.Duration) (first bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if latency > 0 && len(h.samples) < latencySamples {
		h.seen++
		h.samples = append(h.samples, latency)
	}
	if h.up {
		return false
	}
	h.up = true
	return true
}

// setNeighbour stores what local network discovery learned of the host.
func (h *hostState) setNeighbour(n *output.Neighbour) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.neighbour = n
}

// setSweptWithoutTable records that the sweep of local network discovery
// which looked for the host could not read the neighbour table.
func (h *hostState) setSweptWithoutTable() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.withoutTable = true
}

// sweptWithoutTable reports whether the sweep of local network discovery
// which looked for the host could not read the neighbour table, so that the
// host was judged by its answers alone.
func (h *hostState) sweptWithoutTable() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.withoutTable
}

// settle counts a port of a kind in its final state.
func (h *hostState) settle(state portState, kind portKind) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch kind {
	case kindUDP:
		countIn(&h.udp, state)
		return
	case kindSCTP:
		countIn(&h.sctp, state)
		return
	case kindProtocol:
		countIn(&h.protocols, state)
		return
	}
	switch state {
	case stateOpen:
		h.open++
	case stateClosed:
		h.closed++
	case stateUnfiltered:
		h.unfiltered++
	case stateOpenFiltered:
		h.openFiltered++
	default:
		h.filtered++
	}
}

// countIn counts one port in its state among the counts of a transport
// other than TCP.
func countIn(c *output.PortCounts, state portState) {
	switch state {
	case stateOpen:
		c.Open++
	case stateClosed:
		c.Closed++
	case stateFiltered:
		c.Filtered++
	default:
		c.OpenFiltered++
	}
}

// noteFound records the method of host discovery that drew an answer from
// the host, the answer and the port it was sent to, unless an earlier one
// already did.
func (h *hostState) noteFound(by, reason string, port int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.foundBy == "" {
		h.foundBy, h.foundReason, h.foundPort = by, reason, port
	}
}

// postpone marks the port at index as awaiting a retry.
func (h *hostState) postpone(index int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending == nil {
		h.pending = newBitset(h.portCount)
	}
	h.pending.set(index)
}

// unpostpone takes the port at index off the list awaiting a retry and
// reports whether it was on it.
func (h *hostState) unpostpone(index int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.pending.has(index) {
		return false
	}
	h.pending[index/bitsPerWord] &^= 1 << (index % bitsPerWord)
	return true
}

// noteSilence records that a try of the port at index, sending the request
// at the given position, drew nothing, and whether it waited the whole
// ceiling.
func (h *hostState) noteSilence(index, request int, full bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	sets := &h.shortSilent
	if full {
		sets = &h.fullSilent
	}
	for len(*sets) <= request {
		*sets = append(*sets, nil)
	}
	if (*sets)[request] == nil {
		(*sets)[request] = newBitset(h.portCount)
	}
	(*sets)[request].set(index)
}

// owedRequest returns the position of the first request the port at index
// drew nothing to on shortened waits alone, and false when there is none:
// every request the port was sent and stayed silent to was waited for the
// whole ceiling at least once.
func (h *hostState) owedRequest(index int) (int, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for request, short := range h.shortSilent {
		paid := request < len(h.fullSilent) && h.fullSilent[request].has(index)
		if short.has(index) && !paid {
			return request, true
		}
	}
	return 0, false
}

// takePending returns the ports awaiting a retry and clears the list, and
// forgets whether an earlier round's retries were answered.
func (h *hostState) takePending() []int {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.retryAnswered = false
	return h.pending.drain()
}

// retriesAnswered reports whether any retried port answered this round,
// tries that repay a shortened wait left out.
func (h *hostState) retriesAnswered() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.retryAnswered
}

// decide marks the port at index as settled during discovery.
func (h *hostState) decide(index int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.decided == nil {
		h.decided = newBitset(h.portCount)
	}
	h.decided.set(index)
}

// isDecided reports whether discovery already settled the port at index.
func (h *hostState) isDecided(index int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.decided.has(index)
}

// isUp reports whether the host has answered.
func (h *hostState) isUp() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.up
}

// markDown records that discovery drew no answer.
func (h *hostState) markDown() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.down = true
}

// claimLookup reports whether the caller should start the host's reverse
// lookup; it says yes once.
func (h *hostState) claimLookup() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lookedUp {
		return false
	}
	h.lookedUp = true
	return true
}

// setNames stores the reverse names.
func (h *hostState) setNames(names []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.names = names
}

// addOS counts an operating system one of the host's services stated.
func (h *hostState) addOS(name string) {
	if name == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.osTally == nil {
		h.osTally = make(map[string]int)
	}
	h.osTally[name]++
}

// untested returns how many of the host's ports were never settled: those
// skipped for its time limit, or left when the scan was stopped.
func (h *hostState) untested() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.down {
		return 0
	}
	return h.portCount - h.open - h.closed - h.filtered - h.unfiltered - h.openFiltered -
		h.udp.Total() - h.sctp.Total() - h.protocols.Total()
}

// udpClosed returns how many of the host's UDP ports it reported closed.
func (h *hostState) udpClosed() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.udp.Closed
}

// markScanned records that the scan was done with the host's group: host
// discovery, every pass over its ports and every retry ran to the end.
func (h *hostState) markScanned() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.scanned = true
}

// markCut records that the scan was stopped while one of the host's open
// ports was still being identified.
func (h *hostState) markCut() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cut = true
}

// detail builds the host's entry for the report. waitAdapts says whether
// the wait for any port of the scan adapts to its host, which is when the
// entry carries what the adaptive wait learned.
func (h *hostState) detail(cfg Config, waitAdapts bool) output.Host {
	h.mu.Lock()
	defer h.mu.Unlock()
	up, foundBy, foundReason := h.up, h.foundBy, h.foundReason
	if !up && !cfg.Discover && h.scanned {
		// -Pn said every address is up, and this one was scanned as up
		// although nothing of it answered.
		up, foundBy, foundReason = true, output.FoundAssumed, output.ReasonSkipDiscovery
	}
	return output.Host{
		UDP:          countsIf(h.udpScanned, h.udp),
		SCTP:         countsIf(h.sctpScanned, h.sctp),
		Protocols:    countsIf(h.protocolsScanned, h.protocols),
		Unfiltered:   h.unfiltered,
		OpenFiltered: h.openFiltered,
		Route:        h.route,
		Unfinished:   !h.scanned || h.cut,
		Wait:         h.answerWait(cfg, waitAdapts),
		IP:           h.ip,
		Name:         h.target.Name,
		ReverseNames: h.names,
		Up:           up,
		LatencyMS:    medianMS(h.samples),
		FoundBy:      foundBy,
		FoundReason:  foundReason,
		Rejected:     cloneRejected(h.rejected),
		Open:         h.open,
		Closed:       h.closed,
		Filtered:     h.filtered,
		OS:           rankOS(h.osTally),
		Neighbour:    h.neighbour,
		Honeypot:     h.honeypotAssessment(),
	}
}

// noteRejected counts a port of a transport filtered for a reason other
// than silence: an ICMP reject, named by its code, or a report the system
// passed on without one.
func (h *hostState) noteRejected(protocol, reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rejected == nil {
		h.rejected = make(map[string]map[string]int)
	}
	if h.rejected[protocol] == nil {
		h.rejected[protocol] = make(map[string]int)
	}
	h.rejected[protocol][reason]++
}

// cloneRejected copies the counts of rejected ports for the report, so the
// report never shares a map the scan still writes to. Nil stays nil.
func cloneRejected(rejected map[string]map[string]int) map[string]map[string]int {
	if rejected == nil {
		return nil
	}
	out := make(map[string]map[string]int, len(rejected))
	for protocol, reasons := range rejected {
		out[protocol] = maps.Clone(reasons)
	}
	return out
}

// countsIf returns a copy of the counts of a transport the scan tried, and
// nil for one it did not.
func countsIf(scanned bool, counts output.PortCounts) *output.PortCounts {
	if !scanned {
		return nil
	}
	return &counts
}

// roundedMS writes a length of time in milliseconds, to the precision of
// a reported latency.
func roundedMS(d time.Duration) float64 {
	scale := math.Pow10(latencyDecimals)
	return math.Round(float64(d)/float64(time.Millisecond)*scale) / scale
}

// medianMS returns the median of the samples in milliseconds, or zero when
// there are none.
func medianMS(samples []time.Duration) float64 {
	if len(samples) == 0 {
		return 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	mid := len(sorted) / 2
	median := sorted[mid]
	if len(sorted)%2 == 0 {
		median = (sorted[mid-1] + sorted[mid]) / 2
	}
	return roundedMS(median)
}

// rankOS lists the operating systems in a tally, the most often stated
// first and names in alphabetical order among equals.
func rankOS(tally map[string]int) []string {
	if len(tally) == 0 {
		return nil
	}
	names := make([]string, 0, len(tally))
	for name := range tally {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		if tally[a] != tally[b] {
			return tally[b] - tally[a]
		}
		if a < b {
			return -1
		}
		return 1
	})
	return names
}
