package discover

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// methodsOf returns the ways a finding says its device was found.
func methodsOf(f Finding) []string {
	if f.Neighbour == nil {
		return nil
	}
	return f.Neighbour.Methods
}

// TestADeviceThatFiltersEverythingIsFoundByItsHardwareAddress is the case
// the whole package exists for: the device answers nothing the sweep sends,
// but it answered address resolution, and the system's table shows it.
func TestADeviceThatFiltersEverythingIsFoundByItsHardwareAddress(t *testing.T) {
	e := newFakeEngine(t, Config{}, nil, []Entry{resolved("192.168.1.7", "00:00:5e:00:53:07")})
	findings := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7", "192.168.1.8"), Datagram: true})
	found := findings[0]
	if !found.Up || found.Latency != 0 {
		t.Errorf("finding = %+v, want up with no latency: nothing that can be timed answered", found)
	}
	want := &output.Neighbour{HardwareAddress: "00:00:5e:00:53:07", AddressKind: output.AddressUniversal, Interface: "en0",
		Methods: []string{output.MethodNeighbourTable}}
	if got := found.Neighbour; got == nil || got.HardwareAddress != want.HardwareAddress || got.AddressKind != want.AddressKind ||
		got.Interface != want.Interface || !slices.Equal(got.Methods, want.Methods) {
		t.Errorf("neighbour = %+v, want %+v", got, want)
	}
	if empty := findings[1]; empty.Up || empty.Neighbour != nil {
		t.Errorf("an address nothing is at = %+v with %+v", empty, empty.Neighbour)
	}
	if e.datagrams.sentTo("192.168.1.7") != 1 || e.datagrams.sentTo("192.168.1.8") != 1 {
		t.Error("one pass sends each address one datagram")
	}
}

func TestAnEchoAnswerGivesTheLatencyAndComesFirst(t *testing.T) {
	e := newFakeEngine(t, Config{}, nil, []Entry{resolved("192.168.1.7", "02:00:5e:00:53:07")})
	e.echo.answersFrom[netip.MustParseAddr("192.168.1.7")] = 1
	f := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7"), Echo: true, Datagram: true})[0]
	if !f.Up || f.Latency != fakeLatency {
		t.Errorf("finding = %+v", f)
	}
	if got, want := methodsOf(f), []string{output.MethodEcho, output.MethodNeighbourTable}; !slices.Equal(got, want) {
		t.Errorf("methods = %v, want %v", got, want)
	}
	if f.Neighbour.AddressKind != output.AddressLocal {
		t.Errorf("address kind = %q; the address has its local bit set", f.Neighbour.AddressKind)
	}
	if e.datagrams.total() != 0 {
		t.Error("an address that is sent an echo request is not sent a datagram as well")
	}
}

// TestAnEntryHeldFromEarlierDoesNotMakeADeviceUp checks the three ages of an
// entry the system dates: confirmed during the sweep, within the minute
// before it, and long before.
func TestAnEntryHeldFromEarlierDoesNotMakeADeviceUp(t *testing.T) {
	table := []Entry{
		dated("192.168.1.1", "00:00:5e:00:53:01", time.Second),
		dated("192.168.1.2", "00:00:5e:00:53:02", -40*time.Second),
		dated("192.168.1.3", "00:00:5e:00:53:03", -15*time.Minute),
	}
	e := newFakeEngine(t, Config{}, table)
	findings := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.1", "192.168.1.2", "192.168.1.3"), Datagram: true})
	for i, want := range []string{output.MethodNeighbourTable, output.MethodNeighbourTable, output.MethodNeighbourCache} {
		if got := methodsOf(findings[i]); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: methods = %v, want %s", findings[i].Addr, got, want)
		}
	}
	held := findings[2]
	if held.Up || held.Neighbour.HardwareAddress != "00:00:5e:00:53:03" {
		t.Errorf("a device known only from earlier = %+v with %+v: it is reported, and is not up", held, held.Neighbour)
	}
}

// TestAnUndatedEntryIsJudgedAgainstTheTableBefore covers a system that does
// not say when it confirmed an entry: what was there before the sweep is
// held from earlier, what appeared or changed during it is an answer.
func TestAnUndatedEntryIsJudgedAgainstTheTableBefore(t *testing.T) {
	before := []Entry{resolved("192.168.1.1", "00:00:5e:00:53:01"), resolved("192.168.1.2", "00:00:5e:00:53:02"), {Addr: netip.MustParseAddr("192.168.1.3")}}
	after := []Entry{resolved("192.168.1.1", "00:00:5e:00:53:01"), resolved("192.168.1.2", "00:00:5e:00:53:99"),
		resolved("192.168.1.3", "00:00:5e:00:53:03"), resolved("192.168.1.4", "00:00:5e:00:53:04")}
	e := newFakeEngine(t, Config{}, before, after)
	findings := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"), Datagram: true})
	want := []string{output.MethodNeighbourCache, output.MethodNeighbourTable, output.MethodNeighbourTable, output.MethodNeighbourTable}
	for i, f := range findings {
		if got := methodsOf(f); !slices.Equal(got, []string{want[i]}) {
			t.Errorf("%s: methods = %v, want %s", f.Addr, got, want[i])
		}
	}
}

func TestAnEntrySetByHandIsNoEvidence(t *testing.T) {
	static := resolved("192.168.1.7", "00:00:5e:00:53:07")
	static.Permanent = true
	e := newFakeEngine(t, Config{}, []Entry{static})
	if f := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7"), Datagram: true})[0]; f.Up || f.Neighbour != nil {
		t.Errorf("an entry an administrator set made a finding: %+v with %+v", f, f.Neighbour)
	}
}

// TestNothingIsSentToThisMachineOrToTheNetworkItself checks the addresses a
// sweep never sends to: this machine's own, and the network and broadcast
// addresses of the block.
func TestNothingIsSentToThisMachineOrToTheNetworkItself(t *testing.T) {
	e := newFakeEngine(t, Config{})
	quiet := []string{"192.168.1.0", "192.168.1.42", "192.168.1.255", "fe80::42%en0"}
	findings := e.Sweep(context.Background(), Request{Targets: targets(quiet...), Echo: true, Datagram: true, Passes: 3, Connect: e.datagrams.connect})
	if sent := e.echo.total() + e.datagrams.total(); sent != 0 {
		t.Errorf("%d request(s) were sent to addresses that are no other device's: %v %v", sent, e.echo.order, e.datagrams.order)
	}
	for _, f := range findings {
		if f.Up || f.Neighbour != nil {
			t.Errorf("%s: %+v", f.Addr, f)
		}
	}
}

// TestALaterPassReachesOnlyWhatHasNotAnswered checks the passes: each sends
// an address at most one request, and an address that has answered is left
// alone.
func TestALaterPassReachesOnlyWhatHasNotAnswered(t *testing.T) {
	e := newFakeEngine(t, Config{})
	e.echo.answersFrom[netip.MustParseAddr("192.168.1.1")] = 1
	e.echo.answersFrom[netip.MustParseAddr("192.168.1.2")] = 3
	findings := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.1", "192.168.1.2", "192.168.1.3"), Echo: true, Passes: 3})
	for address, want := range map[string]int{"192.168.1.1": 1, "192.168.1.2": 3, "192.168.1.3": 3} {
		if got := e.echo.sentTo(address); got != want {
			t.Errorf("%s was sent %d request(s) over three passes, want %d", address, got, want)
		}
	}
	if !findings[0].Up || !findings[1].Up || findings[2].Up {
		t.Errorf("findings = %+v", findings)
	}
	single := newFakeEngine(t, Config{})
	single.Sweep(context.Background(), Request{Targets: targets("192.168.1.3"), Echo: true})
	if got := single.echo.sentTo("192.168.1.3"); got != 1 {
		t.Errorf("with no number of passes given, %d were made, want one", got)
	}
}

// TestEverySecondPassIsAConnectionAttempt checks the alternation a caller
// asks for by offering a way to connect: a datagram, then a connection
// attempt, then a datagram.
func TestEverySecondPassIsAConnectionAttempt(t *testing.T) {
	e := newFakeEngine(t, Config{})
	connections := newFakeSender(map[string]int{"192.168.1.2": 1})
	var passes []int
	var mu sync.Mutex
	connect := func(ctx context.Context, addr netip.Addr, pass int) (time.Duration, bool) {
		mu.Lock()
		passes = append(passes, pass)
		mu.Unlock()
		return connections.connect(ctx, addr, pass)
	}
	findings := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.1", "192.168.1.2"), Datagram: true, Passes: 3, Connect: connect})
	if e.datagrams.sentTo("192.168.1.1") != 2 || connections.sentTo("192.168.1.1") != 1 {
		t.Errorf("a silent address got %d datagram(s) and %d connection attempt(s) over three passes, want 2 and 1",
			e.datagrams.sentTo("192.168.1.1"), connections.sentTo("192.168.1.1"))
	}
	if e.datagrams.sentTo("192.168.1.2") != 1 || connections.sentTo("192.168.1.2") != 1 {
		t.Error("an address that answered the connection attempt of the second pass was sent to again")
	}
	if !slices.Equal(passes, []int{2, 2}) {
		t.Errorf("connection attempts were made on passes %v, want the second only", passes)
	}
	if got := methodsOf(findings[1]); !slices.Equal(got, []string{output.MethodConnection}) || findings[1].Latency != fakeLatency {
		t.Errorf("found by %v with latency %s", got, findings[1].Latency)
	}
}

// TestAnAddressElsewhereIsOnlyEverConnectedTo checks that the neighbour
// methods stay on attached networks: an address reached through a router
// gets no datagram and no echo request, and the table is not asked about
// it.
func TestAnAddressElsewhereIsOnlyEverConnectedTo(t *testing.T) {
	e := newFakeEngine(t, Config{}, []Entry{resolved("198.51.100.7", "00:00:5e:00:53:07")})
	connections := newFakeSender(nil)
	f := e.Sweep(context.Background(), Request{Targets: targets("198.51.100.7"), Echo: true, Datagram: true, Passes: 2, Connect: connections.connect})[0]
	if e.echo.total()+e.datagrams.total() != 0 || connections.sentTo("198.51.100.7") != 1 {
		t.Errorf("sent %d echo request(s), %d datagram(s) and %d connection attempt(s)", e.echo.total(), e.datagrams.total(), connections.total())
	}
	if f.Up || f.Neighbour != nil {
		t.Errorf("finding = %+v with %+v", f, f.Neighbour)
	}
	if e.table.reads != 0 {
		t.Error("the neighbour table was read for an address that cannot be in it")
	}
}

// TestAnAddressThatAnsweredAConnectionIsOnlyLookedUp covers discovery after
// the scan's own connection attempts: nothing more is sent, and the table
// adds the hardware address.
func TestAnAddressThatAnsweredAConnectionIsOnlyLookedUp(t *testing.T) {
	e := newFakeEngine(t, Config{}, []Entry{dated("192.168.1.7", "00:00:5e:00:53:07", -2*time.Second), dated("192.168.1.8", "00:00:5e:00:53:08", -time.Hour)})
	request := Request{Targets: []Target{{Addr: netip.MustParseAddr("192.168.1.7"), Answered: true}, {Addr: netip.MustParseAddr("192.168.1.8"), Answered: true}}, Echo: true, Datagram: true}
	findings := e.Sweep(context.Background(), request)
	if e.echo.total()+e.datagrams.total() != 0 {
		t.Error("an address that had already answered was sent to again")
	}
	if got, want := methodsOf(findings[0]), []string{output.MethodConnection, output.MethodNeighbourTable}; !slices.Equal(got, want) {
		t.Errorf("methods = %v, want %v", got, want)
	}
	if got := methodsOf(findings[1]); !slices.Equal(got, []string{output.MethodConnection}) || findings[1].Neighbour.HardwareAddress != "00:00:5e:00:53:08" || !findings[1].Up {
		t.Errorf("an address that answered a connection keeps its hardware address though the entry is old: %v %+v", got, findings[1].Neighbour)
	}
}

// TestAConnectionAloneAddsNoNeighbour covers a host that answered the
// scan's connection and that the neighbour table says nothing of (this
// machine's own address, or a system whose table cannot be read): local
// discovery learned nothing, and reports nothing.
func TestAConnectionAloneAddsNoNeighbour(t *testing.T) {
	e := newFakeEngine(t, Config{})
	request := Request{Targets: []Target{{Addr: netip.MustParseAddr("192.168.1.7"), Answered: true}, {Addr: netip.MustParseAddr("192.168.1.42"), Answered: true}}, Echo: true}
	for _, f := range e.Sweep(context.Background(), request) {
		if !f.Up || f.Neighbour != nil {
			t.Errorf("%s: %+v with %+v, want up as the scan found it and nothing added", f.Addr, f, f.Neighbour)
		}
	}
}

func TestWithNothingToSendTheTableIsStillRead(t *testing.T) {
	e := newFakeEngine(t, Config{}, []Entry{dated("192.168.1.7", "00:00:5e:00:53:07", -time.Second)})
	e.echo.refuses = true
	f := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7"), Echo: true, Passes: 4})[0]
	if !f.Up || !slices.Equal(methodsOf(f), []string{output.MethodNeighbourTable}) {
		t.Errorf("finding = %+v with %v", f, methodsOf(f))
	}
	if e.table.reads != 2 {
		t.Errorf("the table was read %d times; with nothing to send, later passes have nothing to add", e.table.reads)
	}
}

// tableUnreadNote is how the note of a sweep that could not read the
// neighbour table begins.
const tableUnreadNote = "The neighbour table could not be read, so devices are found by their answers alone"

// TestATableThatCannotBeReadIsNotedOnce checks what a sweep does when the
// neighbour table cannot be read: a device that answers is found all the
// same, and the person running the scan is told, once and not after every
// reading, that devices are found by their answers alone, with the reason.
//
// It goes to Config.Notef and not to Config.Logf, which a caller shows only
// to someone who asked to hear more: a device that answers nothing but
// address resolution is missed without the table, and that must not depend
// on the verbosity.
func TestATableThatCannotBeReadIsNotedOnce(t *testing.T) {
	e := newFakeEngine(t, Config{})
	e.table.err = errors.New("no table in this test")
	e.echo.answersFrom[netip.MustParseAddr("192.168.1.7")] = 1
	f := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7", "192.168.1.8"), Echo: true, Passes: 2})[0]
	if !f.Up || !slices.Equal(methodsOf(f), []string{output.MethodEcho}) || f.Neighbour.HardwareAddress != "" {
		t.Errorf("a device that answered is found without the table: %+v with %+v", f, f.Neighbour)
	}
	if e.table.reads < 2 {
		t.Fatalf("the table was read %d time(s); this test needs several readings to show the note is said once", e.table.reads)
	}
	if len(e.notes) != 1 || !strings.HasPrefix(e.notes[0], tableUnreadNote) || !strings.HasSuffix(e.notes[0], "no table in this test") {
		t.Errorf("notes over %d readings of the table = %q, want one that begins %q and gives the reason", e.table.reads, e.notes, tableUnreadNote)
	}
	for _, message := range e.logs {
		if strings.Contains(message, "could not be read") {
			t.Errorf("the failure was sent to Logf (%q), which is shown only to someone who asked to hear more", message)
		}
	}
}

// TestASweepWaitsWhileTheSystemChecksAnAddress covers a hardware address the
// system held from earlier and is checking: the sweep reads the table again
// until the check ends, here with the address confirmed.
func TestASweepWaitsWhileTheSystemChecksAnAddress(t *testing.T) {
	checking := dated("192.168.1.7", "00:00:5e:00:53:07", -10*time.Minute)
	checking.Verifying = true
	e := newFakeEngine(t, Config{}, []Entry{checking}, []Entry{checking}, []Entry{checking}, []Entry{dated("192.168.1.7", "00:00:5e:00:53:07", time.Second)})
	f := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7"), Datagram: true})[0]
	if !f.Up || !slices.Equal(methodsOf(f), []string{output.MethodNeighbourTable}) {
		t.Errorf("finding = %+v with %v, want the address confirmed once the check ended", f, methodsOf(f))
	}
}

func TestASweepGivesUpWaitingForACheckThatNeverEnds(t *testing.T) {
	checking := dated("192.168.1.7", "00:00:5e:00:53:07", -10*time.Minute)
	checking.Verifying = true
	e := newFakeEngine(t, Config{}, []Entry{checking})
	var mu sync.Mutex
	clock := fakeNow
	e.Engine.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(verifyLimit / 2)
		return clock
	}
	f := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7"), Datagram: true})[0]
	if f.Up || !slices.Equal(methodsOf(f), []string{output.MethodNeighbourCache}) {
		t.Errorf("finding = %+v with %v", f, methodsOf(f))
	}
}

func TestASweepKeepsToThePaceAndTheLimitInFlight(t *testing.T) {
	const addresses, inFlight = 40, 4
	var all []string
	for i := 1; i <= addresses; i++ {
		all = append(all, fmt.Sprintf("192.168.1.%d", 100+i))
	}
	e := newFakeEngine(t, Config{})
	var mu sync.Mutex
	paced, flying, most := 0, 0, 0
	e.Engine.knock = func(context.Context, netip.Addr, uint16, time.Duration) (time.Duration, bool) {
		mu.Lock()
		flying++
		most = max(most, flying)
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		mu.Lock()
		flying--
		mu.Unlock()
		return 0, false
	}
	pace := func(context.Context) error {
		mu.Lock()
		paced++
		mu.Unlock()
		return nil
	}
	e.Sweep(context.Background(), Request{Targets: targets(all...), Datagram: true, Passes: 2, Pace: pace, InFlight: inFlight})
	if paced != 2*addresses {
		t.Errorf("the pace was asked %d times for %d datagrams", paced, 2*addresses)
	}
	if most > inFlight {
		t.Errorf("%d datagrams awaited their answer at once, the limit being %d", most, inFlight)
	}
}

func TestAStoppedSweepSendsNothingMore(t *testing.T) {
	e := newFakeEngine(t, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	pace := func(ctx context.Context) error {
		cancel()
		return ctx.Err()
	}
	findings := e.Sweep(ctx, Request{Targets: targets("192.168.1.1", "192.168.1.2", "192.168.1.3"), Datagram: true, Passes: 3, Pace: pace})
	if e.datagrams.total() != 0 {
		t.Errorf("%d datagram(s) were sent after the sweep was stopped", e.datagrams.total())
	}
	if len(findings) != 3 {
		t.Errorf("%d findings for 3 targets; a stopped sweep still accounts for every target", len(findings))
	}
}

func TestASweepOfManyAddressesKeepsTheirOrder(t *testing.T) {
	networks := []Network{{Interface: "en0", Prefix: netip.MustParsePrefix("10.0.0.0/16"), Local: netip.MustParseAddr("10.0.0.1")}}
	e := newFakeEngine(t, Config{Networks: networks})
	var all []Target
	for i := range 2*sweepBatch + 10 {
		all = append(all, Target{Addr: netip.AddrFrom4([4]byte{10, 0, byte(1 + i/200), byte(1 + i%200)})})
	}
	last := all[len(all)-1].Addr
	e.echo.answersFrom[last] = 1
	findings := e.Sweep(context.Background(), Request{Targets: all, Echo: true})
	if len(findings) != len(all) {
		t.Fatalf("%d findings for %d targets", len(findings), len(all))
	}
	for i, f := range findings {
		if f.Addr != all[i].Addr {
			t.Fatalf("finding %d is for %s, want %s", i, f.Addr, all[i].Addr)
		}
	}
	if !findings[len(findings)-1].Up || e.echo.total() != len(all) {
		t.Errorf("the last address was not found, or %d requests were sent for %d addresses", e.echo.total(), len(all))
	}
}

// TestConnectionPassesCountsWhatASweepDoes holds ConnectionPasses, which a
// caller uses to say what its sweep will do, to the sweep itself: an
// address that never answers gets exactly that many connection attempts.
func TestConnectionPassesCountsWhatASweepDoes(t *testing.T) {
	for passes, want := range map[int]int{0: 0, 1: 0, 2: 1, 3: 1, 4: 2, 5: 2} {
		if got := ConnectionPasses(passes); got != want {
			t.Errorf("ConnectionPasses(%d) = %d, want %d", passes, got, want)
		}
		e := newFakeEngine(t, Config{})
		connections := newFakeSender(nil)
		e.Sweep(context.Background(), Request{Targets: targets("192.168.1.1"), Datagram: true, Passes: passes, Connect: connections.connect})
		if made := connections.sentTo("192.168.1.1"); made != want {
			t.Errorf("a sweep of %d pass(es) made %d connection attempt(s), and ConnectionPasses says %d", passes, made, want)
		}
	}
}

// rowsPassedOverNote is how the note about two rows of the neighbour table
// that could not be read begins.
const rowsPassedOverNote = "At least 2 row(s) of the neighbour table are in a form RaadMap could not read and were passed over"

// TestRowsOfTheTableThatCouldNotBeReadAreNotedOnce checks what the Engine
// does with a reading of the neighbour table that passed rows over: the
// devices in the rest are found as ever, and the person running the scan is
// told how many rows were left out, once and not after every reading.
//
// The count goes to Config.Notef and not to Config.Logf, which a caller
// shows only to someone who asked to hear more: a device in a row that was
// passed over can be missed, and that must not depend on the verbosity.
func TestRowsOfTheTableThatCouldNotBeReadAreNotedOnce(t *testing.T) {
	e := newFakeEngine(t, Config{}, []Entry{dated("192.168.1.1", "00:00:5e:00:53:01", time.Second)})
	e.table.unread = 2
	if err := e.TableError(context.Background()); err != nil {
		t.Fatalf("a table with rows passed over was refused: %v", err)
	}
	findings := e.Sweep(context.Background(), Request{Targets: targets("192.168.1.1"), Datagram: true, Passes: 2})
	if !findings[0].Up || findings[0].Neighbour == nil || findings[0].Neighbour.HardwareAddress != "00:00:5e:00:53:01" {
		t.Errorf("finding = %+v; a device in the part of the table that was read is found", findings[0])
	}
	if e.table.reads < 2 || len(e.notes) != 1 || !strings.HasPrefix(e.notes[0], rowsPassedOverNote) {
		t.Errorf("notes over %d readings of the table = %q, want one that begins %q", e.table.reads, e.notes, rowsPassedOverNote)
	}
	for _, message := range e.logs {
		if strings.Contains(message, "passed over") {
			t.Errorf("the rows passed over were sent to Logf (%q), which is shown only to someone who asked to hear more", message)
		}
	}
}

// TestNotesGoToLogfWhereNoNotefIsSet covers a caller that set no
// Config.Notef: what it should not miss is not lost, it goes where the
// other messages go. That holds for the rows passed over and for a table
// that could not be read at all.
func TestNotesGoToLogfWhereNoNotefIsSet(t *testing.T) {
	e := newFakeEngine(t, Config{})
	e.cfg.Notef = nil
	e.table.unread = 2
	if err := e.TableError(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.logs) != 1 || !strings.Contains(e.logs[0], "passed over") {
		t.Errorf("messages = %q, want the rows passed over among them", e.logs)
	}

	e = newFakeEngine(t, Config{})
	e.cfg.Notef = nil
	e.table.err = errors.New("no table in this test")
	e.Sweep(context.Background(), Request{Targets: targets("192.168.1.7"), Echo: true})
	if len(e.logs) != 1 || !strings.HasPrefix(e.logs[0], tableUnreadNote) {
		t.Errorf("messages = %q, want the table that could not be read among them", e.logs)
	}
}
