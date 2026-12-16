package scan

import (
	"context"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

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
	// open, closed and filtered count the ports settled in each state.
	open, closed, filtered int
	// samples holds latencies of answered attempts; seen counts them all.
	samples []time.Duration
	seen    int
	// osTally counts the operating systems this host's services stated.
	osTally map[string]int
	// pending holds the ports that gave no answer and await a retry.
	pending bitset
	// decided holds the ports discovery already settled.
	decided bitset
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
	// retryAnswered is set when a retried port answers in the current round.
	retryAnswered bool
	// neighbour is what local network discovery learned of the host, when
	// it is on a network this machine is attached to.
	neighbour *output.Neighbour
	// withoutTable is set when the sweep of local network discovery that
	// looked for the host could not read the neighbour table.
	withoutTable bool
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

// settle counts a port in its final state.
func (h *hostState) settle(state portState) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch state {
	case stateOpen:
		h.open++
	case stateClosed:
		h.closed++
	default:
		h.filtered++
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

// takePending returns the ports awaiting a retry and clears the list, and
// forgets whether an earlier round's retries were answered.
func (h *hostState) takePending() []int {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.retryAnswered = false
	return h.pending.drain()
}

// retriesAnswered reports whether any retried port answered this round.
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
	return h.portCount - h.open - h.closed - h.filtered
}

// detail builds the host's entry for the report.
func (h *hostState) detail() output.Host {
	h.mu.Lock()
	defer h.mu.Unlock()
	return output.Host{
		IP:           h.ip,
		Name:         h.target.Name,
		ReverseNames: h.names,
		Up:           h.up,
		LatencyMS:    medianMS(h.samples),
		Open:         h.open,
		Closed:       h.closed,
		Filtered:     h.filtered,
		OS:           rankOS(h.osTally),
		Neighbour:    h.neighbour,
	}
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
	scale := math.Pow10(latencyDecimals)
	return math.Round(float64(median)/float64(time.Millisecond)*scale) / scale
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
