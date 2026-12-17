package packet

import "sync"

// Exchange matches replies to the probes that caused them. It is the one
// place a scan of any kind learns that its probe was answered.
//
// A scan calls Expect before it sends, naming the flow of its probe and a
// rule that tells a true answer from a stray packet of the same flow (an
// acknowledgement number that fits, say). The transport offers every
// packet it reads to Deliver. A packet nobody waits for, or that the rule
// of whoever waits turns down, is dropped: a machine receives a great deal
// that no scan asked for.
//
// An Exchange is safe for use by several goroutines.
type Exchange struct {
	mu      sync.Mutex
	waiting map[Flow][]*waiter
}

// waiter is one probe waiting for its answer.
type waiter struct {
	// accept is the scan's rule for a true answer.
	accept func(Reply) bool
	// answer carries the first reply accepted; it holds one so Deliver
	// never waits for the scan to read it.
	answer chan Reply
}

// NewExchange returns an Exchange nobody waits on yet.
func NewExchange() *Exchange {
	return &Exchange{waiting: make(map[Flow][]*waiter)}
}

// Expect registers a probe about to be sent on a flow. The channel returned
// receives the first reply of that flow that accept approves, and no other.
// The caller must call done when it stops waiting, answered or not. accept
// is called with the Exchange locked, so it must only look at the reply.
func (x *Exchange) Expect(flow Flow, accept func(Reply) bool) (answer <-chan Reply, done func()) {
	w := &waiter{accept: accept, answer: make(chan Reply, 1)}
	x.mu.Lock()
	x.waiting[flow] = append(x.waiting[flow], w)
	x.mu.Unlock()
	return w.answer, func() { x.forget(flow, w) }
}

// forget removes a waiter that has stopped waiting.
func (x *Exchange) forget(flow Flow, gone *waiter) {
	x.mu.Lock()
	defer x.mu.Unlock()
	rest := x.waiting[flow][:0]
	for _, w := range x.waiting[flow] {
		if w != gone {
			rest = append(rest, w)
		}
	}
	if len(rest) == 0 {
		delete(x.waiting, flow)
		return
	}
	x.waiting[flow] = rest
}

// Deliver offers a reply to whoever waits on its flow and reports whether
// anybody took it. A waiter takes one reply only: once answered, it turns
// later packets down.
func (x *Exchange) Deliver(reply Reply) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	taken := false
	for _, w := range x.waiting[reply.Flow] {
		if len(w.answer) > 0 || !w.accept(reply) {
			continue
		}
		w.answer <- reply
		taken = true
	}
	return taken
}

// Waiting reports how many probes wait for an answer.
func (x *Exchange) Waiting() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	n := 0
	for _, list := range x.waiting {
		n += len(list)
	}
	return n
}
