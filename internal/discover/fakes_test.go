package discover

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// The fakes in this file stand in for everything a sweep sends, so the
// tests of the sweep itself put nothing on any network: the addresses they
// use are never reached.

// fakeNow is the moment every faked sweep begins.
var fakeNow = time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)

// fakeLatency is how quickly a faked device answers.
const fakeLatency = 3 * time.Millisecond

// fakeSender answers echo requests, datagrams and connection attempts from
// a script, and counts what was sent to whom.
type fakeSender struct {
	mu sync.Mutex
	// answersFrom says from which request (counted from 1) an address
	// starts to answer; an address that is not listed never answers.
	answersFrom map[netip.Addr]int
	// sent counts the requests sent to each address.
	sent map[netip.Addr]int
	// order lists every address sent to, in the order of sending.
	order []netip.Addr
	// refuses makes the sender unusable, as on a system that forbids it,
	// and refusesIPv6 unusable for IPv6 addresses alone, as on a system
	// that has IPv6 switched off.
	refuses, refusesIPv6 bool
	// groupReplies are the answers to a request to a multicast group, and
	// groups the groups that were asked.
	groupReplies []echoReply
	groups       []netip.Addr
}

// newFakeSender returns a sender whose listed addresses answer from the
// given request on.
func newFakeSender(answersFrom map[string]int) *fakeSender {
	f := &fakeSender{answersFrom: make(map[netip.Addr]int), sent: make(map[netip.Addr]int)}
	for address, from := range answersFrom {
		f.answersFrom[netip.MustParseAddr(address)] = from
	}
	return f
}

// request records one request to addr and reports whether it is answered.
func (f *fakeSender) request(addr netip.Addr) (time.Duration, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent[addr]++
	f.order = append(f.order, addr)
	from, listed := f.answersFrom[addr]
	if listed && f.sent[addr] >= from {
		return fakeLatency, true
	}
	return 0, false
}

// sentTo returns how many requests were sent to an address.
func (f *fakeSender) sentTo(address string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent[netip.MustParseAddr(address)]
}

// total returns how many requests were sent in all.
func (f *fakeSender) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.order)
}

// The methods below make a fakeSender a pinger.

func (f *fakeSender) available(family Family) error {
	if f.refuses || (f.refusesIPv6 && family == IPv6) {
		return errors.New("echo requests are refused in this test")
	}
	return nil
}

func (f *fakeSender) usable(addr netip.Addr) bool { return f.available(FamilyOf(addr)) == nil }

func (f *fakeSender) ping(_ context.Context, addr netip.Addr, _ time.Duration) (time.Duration, bool) {
	return f.request(addr)
}

func (f *fakeSender) gather(_ context.Context, group netip.Addr, _ time.Duration) []echoReply {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.groups = append(f.groups, group)
	return f.groupReplies
}

func (f *fakeSender) close() error { return nil }

// knock makes a fakeSender a knockFunc.
func (f *fakeSender) knock(_ context.Context, addr netip.Addr, _ uint16, _ time.Duration) (time.Duration, bool) {
	return f.request(addr)
}

// connect makes a fakeSender a ConnectFunc.
func (f *fakeSender) connect(_ context.Context, addr netip.Addr, _ int) (time.Duration, bool) {
	return f.request(addr)
}

// fakeTable is a neighbour table that changes from one reading to the next.
type fakeTable struct {
	mu sync.Mutex
	// readings are the successive states of the table; the last one stays.
	readings [][]Entry
	// reads counts the readings made.
	reads int
	// err, when set, is what every reading returns, or only the readings
	// errOnly lists (counted from 1) when it lists any.
	err     error
	errOnly []int
	// unread is how many rows every reading reports as passed over.
	unread int
}

// read is the tableReader of the fake.
func (f *fakeTable) read(context.Context) ([]Entry, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.err != nil && (len(f.errOnly) == 0 || slices.Contains(f.errOnly, f.reads)) {
		return nil, 0, f.err
	}
	if len(f.readings) == 0 {
		return nil, f.unread, nil
	}
	return f.readings[min(f.reads, len(f.readings))-1], f.unread, nil
}

// fakeEngine is an Engine whose every sender is a fake, with the fakes
// themselves for a test to script and question.
type fakeEngine struct {
	*Engine
	echo, datagrams *fakeSender
	table           *fakeTable
	// logs are the messages sent to Config.Logf, and notes the messages
	// sent to Config.Notef, each written out.
	logs  []string
	notes []string
}

// testNetworks is the machine the faked sweeps run on: one wireless network
// and the loopback interface.
func testNetworks() []Network {
	return []Network{
		{Interface: "lo0", Prefix: netip.MustParsePrefix("127.0.0.0/8"), Local: netip.MustParseAddr("127.0.0.1"), Loopback: true},
		{Interface: "en0", Prefix: netip.MustParsePrefix("192.168.1.0/24"), Local: netip.MustParseAddr("192.168.1.42")},
		{Interface: "en0", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::42%en0")},
		{Interface: "en0", Prefix: netip.MustParsePrefix("fd00:db8::/64"), Local: netip.MustParseAddr("fd00:db8::42")},
	}
}

// newFakeEngine returns an Engine on testNetworks in which no echo request,
// datagram or reading of the table reaches the system. readings script the
// neighbour table.
func newFakeEngine(t *testing.T, cfg Config, readings ...[]Entry) *fakeEngine {
	t.Helper()
	if cfg.Networks == nil {
		cfg.Networks = testNetworks()
	}
	f := &fakeEngine{echo: newFakeSender(nil), datagrams: newFakeSender(nil), table: &fakeTable{readings: readings}}
	cfg.Logf = func(format string, args ...any) { f.logs = append(f.logs, fmt.Sprintf(format, args...)) }
	cfg.Notef = func(format string, args ...any) { f.notes = append(f.notes, fmt.Sprintf(format, args...)) }
	f.Engine = New(cfg)
	_ = f.Engine.echo.close()
	f.Engine.echo = f.echo
	f.Engine.knock = f.datagrams.knock
	f.Engine.table = f.table.read
	f.Engine.now = func() time.Time { return fakeNow }
	return f
}

// targets builds the targets of a request from addresses.
func targets(addresses ...string) []Target {
	out := make([]Target, len(addresses))
	for i, address := range addresses {
		out[i] = Target{Addr: netip.MustParseAddr(address)}
	}
	return out
}

// resolved is a neighbour entry with a hardware address, as the table shows
// a device on en0 once it has answered address resolution.
func resolved(address, hardware string) Entry {
	return Entry{Addr: netip.MustParseAddr(address), Hardware: mac(hardware), Interface: "en0"}
}

// dated is resolved with the moment the system last confirmed it, counted
// from the start of the sweep.
func dated(address, hardware string, fromStart time.Duration) Entry {
	e := resolved(address, hardware)
	e.Confirmed = fakeNow.Add(fromStart)
	return e
}
