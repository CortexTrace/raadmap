package packet

import (
	"sync"
	"testing"
)

// anyReply accepts every reply of a flow.
func anyReply(Reply) bool { return true }

func TestAReplyReachesWhoeverWaitsOnItsFlow(t *testing.T) {
	x := NewExchange()
	flow := NewFlow(ProtoTCP, target4, 80, 40000)
	other := NewFlow(ProtoTCP, target4, 81, 40000)
	answer, done := x.Expect(flow, anyReply)
	silent, doneSilent := x.Expect(other, anyReply)
	defer doneSilent()

	if !x.Deliver(Reply{Flow: flow, TCP: TCPHeader{Seq: 5}}) {
		t.Fatal("a reply on an awaited flow was not taken")
	}
	if got := <-answer; got.TCP.Seq != 5 {
		t.Errorf("the reply delivered = %+v", got)
	}
	if len(silent) != 0 {
		t.Error("a reply reached a probe of another flow")
	}
	// One probe has one answer: a second packet of the flow is dropped.
	x.Deliver(Reply{Flow: flow, TCP: TCPHeader{Seq: 6}})
	if x.Deliver(Reply{Flow: flow, TCP: TCPHeader{Seq: 7}}) {
		t.Error("an answered probe took another reply")
	}
	done()
	if x.Deliver(Reply{Flow: flow}) {
		t.Error("a reply was taken after its probe stopped waiting")
	}
	if got := x.Waiting(); got != 1 {
		t.Errorf("%d probes wait, want the one that was not answered", got)
	}
}

func TestAStrayPacketOfTheFlowIsDropped(t *testing.T) {
	x := NewExchange()
	flow := NewFlow(ProtoTCP, target4, 80, 40000)
	answer, done := x.Expect(flow, func(r Reply) bool { return r.TCP.Ack == 7001 })
	defer done()
	if x.Deliver(Reply{Flow: flow, TCP: TCPHeader{Ack: 1}}) {
		t.Error("a packet the probe's rule turns down was taken")
	}
	if !x.Deliver(Reply{Flow: flow, TCP: TCPHeader{Ack: 7001}}) || (<-answer).TCP.Ack != 7001 {
		t.Error("the true answer after a stray packet was not delivered")
	}
}

func TestTwoProbesOfOneFlowAreBothAnswered(t *testing.T) {
	x := NewExchange()
	flow := NewFlow(ProtoTCP, target4, 80, 40000)
	first, doneFirst := x.Expect(flow, anyReply)
	second, doneSecond := x.Expect(flow, anyReply)
	x.Deliver(Reply{Flow: flow})
	if len(first) != 1 || len(second) != 1 {
		t.Errorf("answers held: %d and %d, want one each", len(first), len(second))
	}
	doneFirst()
	if got := x.Waiting(); got != 1 {
		t.Errorf("%d probes wait after one stopped, want 1", got)
	}
	doneSecond()
	if got := x.Waiting(); got != 0 {
		t.Errorf("%d probes wait after both stopped, want 0", got)
	}
}

// TestTheExchangeIsSafeForManyAtOnce is run with the race detector: probes
// are registered, answered and withdrawn from many goroutines at once.
func TestTheExchangeIsSafeForManyAtOnce(t *testing.T) {
	x := NewExchange()
	var wg sync.WaitGroup
	for port := range uint16(200) {
		flow := NewFlow(ProtoTCP, target4, port, 40000)
		answer, done := x.Expect(flow, anyReply)
		wg.Go(func() { x.Deliver(Reply{Flow: flow}) })
		wg.Go(func() {
			<-answer
			done()
		})
	}
	wg.Wait()
	if got := x.Waiting(); got != 0 {
		t.Errorf("%d probes still wait", got)
	}
}
