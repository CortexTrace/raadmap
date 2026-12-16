package discover

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// This file makes an Engine that reaches no network and reads no table of
// the system, for the tests of the packages that use an Engine (the command,
// above all). Everything else about it is the real thing: which interfaces
// the all-nodes request goes out on, which addresses are kept, what is
// refused. So a test that drives one checks the rules of this package and
// the caller's use of them together, and puts nothing on any wire.
//
// The tests of this package itself use the fakes of fakes_test.go, which can
// script more (a table that changes between readings, a device that answers
// late).

// Script says how the machine and the network of a scripted Engine behave.
type Script struct {
	// Table is what every reading of the neighbour table returns.
	Table []Entry
	// TableError, when set, is returned by every reading in place of Table,
	// or by the readings FailedReadings lists when it lists any.
	TableError error
	// NoTableReader scripts a build that has no reader for the neighbour
	// table of its system (Windows, today): the Engine reports that it
	// cannot read one (Engine.TableSupported), and every reading fails
	// with the reason such a build gives, whatever the fields above say.
	NoTableReader bool
	// FailedReadings keeps TableError to the readings it lists, counted
	// from 1 in the order the Engine makes them; every other reading
	// returns Table. It scripts a table that cannot be read now and then:
	// by the search for IPv6 devices and not by the sweeps after it, say.
	FailedReadings []int
	// UnreadRows is how many rows every reading reports beside Table as
	// rows it could not make sense of and passed over.
	UnreadRows int
	// AllNodes are the addresses the answers to a request to the IPv6
	// all-nodes group come from. A device chooses the address it answers
	// from, so a test may list any address here.
	AllNodes []netip.Addr
	// NoEcho lists the address families this machine refuses echo requests
	// in, as a system that forbids them does.
	NoEcho []Family
	// Echo lists the devices that answer an echo request. Every other
	// address leaves one unanswered.
	Echo []netip.Addr
	// Datagram lists the devices that answer an empty datagram by
	// reporting that nothing listens on the port it was sent to. Every
	// other address leaves one unanswered.
	Datagram []netip.Addr
}

// scriptedLatency is how quickly everything on a scripted network answers.
const scriptedLatency = time.Millisecond

// errScriptedNoEcho is why a scripted machine refuses echo requests.
var errScriptedNoEcho = errors.New("echo requests are refused on this scripted machine")

// Wire records what a scripted Engine would have put on the network. It is
// safe to read while the Engine is in use.
type Wire struct {
	mu     sync.Mutex
	script Script
	groups []netip.Addr
	sent   []netip.Addr
	// readings counts the readings of the neighbour table made so far.
	readings int
}

// NewScripted returns an Engine for the networks of cfg that sends nothing
// and reads Script.Table for its neighbour table, with the Wire that records
// what it would have sent.
func NewScripted(cfg Config, script Script) (*Engine, *Wire) {
	wire := &Wire{script: script}
	e := New(cfg)
	_ = e.echo.close()
	e.echo = wire
	e.knock = wire.knock
	e.table = wire.table
	e.tableSupported = !script.NoTableReader
	return e, wire
}

// Groups returns the multicast groups a request was sent to, in order, each
// with the interface it went out on as its zone.
func (w *Wire) Groups() []netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.groups)
}

// Sent returns every single address an echo request or a datagram was sent
// to, in order.
func (w *Wire) Sent() []netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.sent)
}

// table is the tableReader of a scripted Engine.
func (w *Wire) table(context.Context) ([]Entry, int, error) {
	w.mu.Lock()
	w.readings++
	reading := w.readings
	w.mu.Unlock()
	if w.script.NoTableReader {
		return nil, 0, errNoTableReader
	}
	if w.script.fails(reading) {
		return nil, 0, w.script.TableError
	}
	return slices.Clone(w.script.Table), w.script.UnreadRows, nil
}

// Readings returns how many readings of the neighbour table the Engine has
// made, so a test that scripts FailedReadings can check its count.
func (w *Wire) Readings() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.readings
}

// fails reports whether the reading with this number, counted from 1,
// returns TableError.
func (s Script) fails(reading int) bool {
	if s.TableError == nil {
		return false
	}
	return len(s.FailedReadings) == 0 || slices.Contains(s.FailedReadings, reading)
}

// knock is the knockFunc of a scripted Engine: the datagram is recorded, and
// answered by the devices Script.Datagram lists and by no other.
func (w *Wire) knock(_ context.Context, addr netip.Addr, _ uint16, _ time.Duration) (time.Duration, bool) {
	w.record(addr)
	return answerOf(w.script.Datagram, addr)
}

// answerOf is the answer of a scripted network to something sent to addr:
// an answer after scriptedLatency when answering lists the address, and
// none otherwise.
func answerOf(answering []netip.Addr, addr netip.Addr) (time.Duration, bool) {
	if !slices.Contains(answering, addr) {
		return 0, false
	}
	return scriptedLatency, true
}

// record notes one address something was sent to.
func (w *Wire) record(addr netip.Addr) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sent = append(w.sent, addr)
}

// The methods below make a Wire the pinger of a scripted Engine.

func (w *Wire) available(family Family) error {
	if slices.Contains(w.script.NoEcho, family) {
		return errScriptedNoEcho
	}
	return nil
}

func (w *Wire) usable(addr netip.Addr) bool {
	return w.available(FamilyOf(addr)) == nil
}

// ping records the request, which the devices Script.Echo lists answer and
// no other.
func (w *Wire) ping(_ context.Context, addr netip.Addr, _ time.Duration) (time.Duration, bool) {
	w.record(addr)
	return answerOf(w.script.Echo, addr)
}

// gather records the group asked and returns the scripted answers.
func (w *Wire) gather(_ context.Context, group netip.Addr, _ time.Duration) []echoReply {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.groups = append(w.groups, group)
	replies := make([]echoReply, len(w.script.AllNodes))
	for i, from := range w.script.AllNodes {
		replies[i] = echoReply{from: from, latency: scriptedLatency}
	}
	return replies
}

func (w *Wire) close() error { return nil }
