package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// mac parses a hardware address for a test.
func mac(text string) net.HardwareAddr {
	hardware, err := net.ParseMAC(text)
	if err != nil {
		panic(err)
	}
	return hardware
}

func TestEntryAnsweredWhenTheSystemDatesIt(t *testing.T) {
	start := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	entry := Entry{Addr: netip.MustParseAddr("192.0.2.1"), Hardware: mac("00:00:5e:00:53:01")}
	// A dated entry is judged by its date alone, whatever the table held.
	before := newSnapshot([]Entry{entry})
	for confirmed, want := range map[time.Duration]bool{
		5 * time.Second:     true,  // during the sweep
		-30 * time.Second:   true,  // within the minute before it
		-61 * time.Second:   false, // longer ago
		-20 * time.Minute:   false,
		-recentConfirmation: true,
	} {
		entry.Confirmed = start.Add(confirmed)
		if got := entry.answered(start, before); got != want {
			t.Errorf("confirmed %s from the start: answered = %v, want %v", confirmed, got, want)
		}
	}
	entry.Permanent = true
	entry.Confirmed = start
	if entry.answered(start, before) {
		t.Error("an entry set by hand is no answer")
	}
}

func TestEntryAnsweredWhenTheSystemDoesNotDateIt(t *testing.T) {
	start := time.Now()
	addr := netip.MustParseAddr("fe80::1%en0")
	entry := Entry{Addr: addr, Hardware: mac("00:00:5e:00:53:01")}
	if !entry.answered(start, snapshot{}) {
		t.Error("an entry that was not in the table before the sweep was resolved during it")
	}
	if !entry.answered(start, newSnapshot([]Entry{{Addr: addr}})) {
		t.Error("an entry that was still unresolved before the sweep was resolved during it")
	}
	if !entry.answered(start, newSnapshot([]Entry{{Addr: addr, Hardware: mac("00:00:5e:00:53:99")}})) {
		t.Error("an entry whose hardware address changed was resolved during the sweep")
	}
	if entry.answered(start, newSnapshot([]Entry{entry})) {
		t.Error("an entry unchanged since before the sweep is no answer")
	}
	if (Entry{Addr: addr}).answered(start, snapshot{}) {
		t.Error("an entry with no hardware address is no answer")
	}
}

func TestSnapshotPrefersTheResolvedRow(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	resolved := Entry{Addr: addr, Hardware: mac("00:00:5e:00:53:01"), Interface: "en0"}
	for _, rows := range [][]Entry{{resolved, {Addr: addr}}, {{Addr: addr}, resolved}} {
		if got := newSnapshot(rows)[addr]; !got.Complete() {
			t.Errorf("of two rows for one address the unresolved one was kept: %+v", rows)
		}
	}
}

// TestTheReadingsOfTheTableAreKeptForTheReport checks what an Engine
// remembers of its readings of the neighbour table. A note on the screen is
// gone when the scan ends, so the report of the run says the same, and it
// can only say what the Engine kept: the most rows that any one reading
// passed over, and the reason of the first reading a sweep could not make.
func TestTheReadingsOfTheTableAreKeptForTheReport(t *testing.T) {
	ctx := context.Background()
	whole := newFakeEngine(t, Config{}, []Entry{resolved("192.168.1.1", "00:00:5e:00:53:01")})
	if got := whole.TableReading(); got != (TableReading{}) || got.Caveats() != nil {
		t.Errorf("before any reading: %+v with caveats %+v, want nothing to report", got, got.Caveats())
	}
	whole.Sweep(ctx, Request{Targets: targets("192.168.1.1"), Datagram: true})
	if got := whole.TableReading(); whole.table.reads == 0 || got != (TableReading{}) || got.Caveats() != nil {
		t.Errorf("after %d whole reading(s): %+v with caveats %+v, want nothing to report", whole.table.reads, got, got.Caveats())
	}

	// The rows passed over differ from one reading to the next, as they
	// would on a table that changes while a sweep fills it. The report
	// gives the most: it must not say fewer rows than a reading left out.
	partial := newFakeEngine(t, Config{})
	for _, unread := range []int{2, 5, 1, 0} {
		partial.table.unread = unread
		if err := partial.TableError(ctx); err != nil {
			t.Fatalf("a table with %d row(s) passed over was refused: %v", unread, err)
		}
	}
	got := partial.TableReading()
	if got.UnreadRows != 5 || got.SweepFailure != nil || got.SearchFailure != nil {
		t.Errorf("after readings that passed over 2, 5, 1 and 0 rows: %+v, want the most, 5, and no failure", got)
	}
	if want := []output.Caveat{output.NeighbourTablePartial(5)}; !slices.Equal(got.Caveats(), want) {
		t.Errorf("caveats = %+v, want %+v", got.Caveats(), want)
	}
	// The note is the caveat's sentence. It was said when rows were first
	// passed over and again when a reading passed over more, and never for
	// a reading that passed over no more: so the last note said is the
	// sentence of the report, figure and all.
	wantNotes := []string{output.NeighbourTablePartial(2).Text, output.NeighbourTablePartial(5).Text}
	if !slices.Equal(partial.notes, wantNotes) {
		t.Errorf("notes over readings that passed over 2, 5, 1 and 0 rows = %q, want %q", partial.notes, wantNotes)
	}
	if last := partial.notes[len(partial.notes)-1]; last != got.Caveats()[0].Text {
		t.Errorf("the last note said, %q, is not the sentence of the report, %q", last, got.Caveats()[0].Text)
	}

	// Sweeps that cannot read the table, after readings that passed rows
	// over: the report says both, and keeps the reason of the first sweep
	// that failed.
	first, later := errors.New("the first reason"), errors.New("a later reason")
	for _, reason := range []error{first, later} {
		partial.table.err = reason
		partial.Sweep(ctx, Request{Targets: targets("192.168.1.1"), Datagram: true})
	}
	got = partial.TableReading()
	if !errors.Is(got.SweepFailure, first) || got.SearchFailure != nil || got.UnreadRows != 5 {
		t.Errorf("after two sweeps that could not read the table: %+v, want the first reason and the 5 rows kept", got)
	}
	want := []output.Caveat{output.NeighbourTablePartial(5), output.NeighbourTableUnread("the first reason")}
	if !slices.Equal(got.Caveats(), want) {
		t.Errorf("caveats = %+v, want %+v", got.Caveats(), want)
	}
}

// TestANoteOfRowsPassedOverIsALowerBound holds the wording to what a note
// can know. A run reads the table many times, and the note is printed while
// it goes on, before the figure of the report is settled. So both say "at
// least": the note stays true whatever a later reading finds, and a note
// and a caveat that give the same figure are the same sentence.
func TestANoteOfRowsPassedOverIsALowerBound(t *testing.T) {
	e := newFakeEngine(t, Config{})
	e.table.unread = 3
	for range 4 {
		if err := e.TableError(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	caveats := e.TableReading().Caveats()
	if len(caveats) != 1 || len(e.notes) != 1 || e.notes[0] != caveats[0].Text {
		t.Fatalf("over four readings that each passed over 3 rows: notes %q, caveats %+v; want one note, the caveat's sentence", e.notes, caveats)
	}
	if !strings.HasPrefix(e.notes[0], "At least 3 row(s) ") || caveats[0].UnreadRows != 3 {
		t.Errorf("the note %q and the caveat %+v should give the figure as a lower bound: at least 3 row(s)", e.notes[0], caveats[0])
	}
}

// TestAReadingNobodyWentWithoutLeavesNoCaveat covers the question a caller
// asks before a run (TableError). Its answer is the caller's to act on: the
// command refuses the run, or goes on. Nothing was looked for without the
// table, so a failure there must not put into the report that devices were
// found by their answers alone.
func TestAReadingNobodyWentWithoutLeavesNoCaveat(t *testing.T) {
	e := newFakeEngine(t, Config{})
	broken := errors.New("no table in this test")
	e.table.err = broken
	if err := e.TableError(context.Background()); !errors.Is(err, broken) {
		t.Fatalf("TableError() = %v, want the reading's own error", err)
	}
	if got := e.TableReading(); got != (TableReading{}) || got.Caveats() != nil || len(e.notes) != 0 {
		t.Errorf("after a question that failed: %+v, caveats %+v, notes %q; want nothing kept and nothing said",
			got, got.Caveats(), e.notes)
	}
}

// TestTheNoteAndTheCaveatOfAFailedReadingAreOneSentence is the rule that a
// note and the report never say two different things of one fact, for the
// two readings that can fail: a sweep's, and that of the search for IPv6
// devices. Each has a caveat of its own, whose sentence is the note that
// was printed, and neither is taken for the other.
//
// The search's failure in particular must not leave the report saying that
// devices were found by their answers alone: the sweeps that follow read
// the table for themselves, and here they read it.
func TestTheNoteAndTheCaveatOfAFailedReadingAreOneSentence(t *testing.T) {
	ctx := context.Background()
	broken := errors.New("no table in this test")
	sweep := Request{Targets: targets("192.168.1.1"), Datagram: true}

	searched := newFakeEngine(t, Config{}, []Entry{resolved("192.168.1.1", "00:00:5e:00:53:01")})
	searched.table.err = broken
	searched.Multicast(ctx, time.Second, nil)
	searched.table.err = nil
	searched.Sweep(ctx, sweep)
	if searched.table.reads < 2 {
		t.Fatalf("the table was read %d time(s); this test needs the search's reading and a sweep's after it", searched.table.reads)
	}
	caveats := searched.TableReading().Caveats()
	if want := []output.Caveat{output.IPv6SearchTableUnread(broken.Error())}; !slices.Equal(caveats, want) {
		t.Fatalf("after a search that could not read the table and a sweep that could, caveats = %+v, want %+v", caveats, want)
	}
	if len(searched.notes) != 1 || searched.notes[0] != caveats[0].Text {
		t.Errorf("notes = %q, want the one sentence the caveat gives: %q", searched.notes, caveats[0].Text)
	}

	swept := newFakeEngine(t, Config{})
	swept.table.err = broken
	swept.Sweep(ctx, sweep)
	caveats = swept.TableReading().Caveats()
	if want := []output.Caveat{output.NeighbourTableUnread(broken.Error())}; !slices.Equal(caveats, want) {
		t.Fatalf("after a sweep that could not read the table, caveats = %+v, want %+v", caveats, want)
	}
	if len(swept.notes) != 1 || swept.notes[0] != caveats[0].Text {
		t.Errorf("notes = %q, want the one sentence the caveat gives: %q", swept.notes, caveats[0].Text)
	}

	// Both in one run: two notes, two caveats, each pair one sentence.
	both := newFakeEngine(t, Config{})
	both.table.err = broken
	both.Multicast(ctx, time.Second, nil)
	both.Multicast(ctx, time.Second, nil)
	both.Sweep(ctx, sweep)
	said := make([]string, 0, len(both.notes))
	for _, caveat := range both.TableReading().Caveats() {
		said = append(said, caveat.Text)
	}
	slices.Sort(said)
	noted := slices.Sorted(slices.Values(both.notes))
	if len(noted) != 2 || !slices.Equal(noted, said) {
		t.Errorf("notes = %q and caveats = %q, want the same two sentences, each said once", noted, said)
	}
}

// TestAFindingSaysWhetherItsSweepReadTheTable is the fact a caller needs to
// word a message about an address that gave no answer: whether the sweep
// that looked for the address read the neighbour table. It is a fact of
// each sweep. A sweep that could not read the table says so of its
// addresses; the next one, which reads it, says nothing of the kind, and
// its addresses did give no answer to the table.
func TestAFindingSaysWhetherItsSweepReadTheTable(t *testing.T) {
	ctx := context.Background()
	broken := errors.New("no table in this test")
	silent := Request{Targets: targets("192.168.1.7", "192.168.1.8"), Datagram: true}
	unread := func(findings []Finding) []bool {
		out := make([]bool, len(findings))
		for i, found := range findings {
			out[i] = found.TableUnread
		}
		return out
	}

	e := newFakeEngine(t, Config{})
	e.table.err = broken
	if got := unread(e.Sweep(ctx, silent)); !slices.Equal(got, []bool{true, true}) {
		t.Errorf("a sweep that could not read the table: TableUnread = %v, want it said of both addresses", got)
	}
	e.table.err = nil
	if got := unread(e.Sweep(ctx, silent)); !slices.Equal(got, []bool{false, false}) {
		t.Errorf("the sweep after it, which read the table: TableUnread = %v, want it said of neither address", got)
	}

	// One reading of several is enough. The table is read before the
	// first pass and after it; here only the second reading fails, and
	// the sweep cannot say what the table held once the device had been
	// asked.
	flaky := newFakeEngine(t, Config{})
	flaky.table.err, flaky.table.errOnly = broken, []int{2}
	got := unread(flaky.Sweep(ctx, silent))
	if flaky.table.reads != 2 {
		t.Fatalf("the sweep read the table %d time(s); this test needs the reading before the pass and the one after", flaky.table.reads)
	}
	if !slices.Equal(got, []bool{true, true}) {
		t.Errorf("a sweep whose second reading failed: TableUnread = %v, want it said of both addresses", got)
	}

	// The table never holds this machine's loopback addresses, so a sweep
	// of them makes no reading and none can have failed. In a sweep of
	// both kinds only the address the table could have held went without.
	loopback := newFakeEngine(t, Config{Loopback: true})
	loopback.table.err = broken
	if got := unread(loopback.Sweep(ctx, Request{Targets: targets("127.0.0.9"), Datagram: true})); loopback.table.reads != 0 || got[0] {
		t.Errorf("a sweep of a loopback address read the table %d time(s) and says TableUnread = %v, want no reading and false", loopback.table.reads, got)
	}
	mixed := unread(loopback.Sweep(ctx, Request{Targets: targets("127.0.0.9", "192.168.1.7"), Datagram: true}))
	if !slices.Equal(mixed, []bool{false, true}) {
		t.Errorf("a sweep of a loopback address and an attached one: TableUnread = %v, want it said of the attached one alone", mixed)
	}
}

// TestAnEngineOfThisSystemSaysWhatItsBuildCanRead holds the Engine a run
// uses to the build it is part of: it reads the neighbour table exactly
// when this build has a reader for this system. A caller words its
// messages by the Engine's answer, so an Engine that said otherwise would
// have a run announce a method it cannot use, or keep quiet about one it
// can.
func TestAnEngineOfThisSystemSaysWhatItsBuildCanRead(t *testing.T) {
	e := New(Config{})
	defer e.Close()
	if e.TableSupported() != TableSupported() {
		t.Errorf("the Engine says TableSupported() = %v, and this build %v", e.TableSupported(), TableSupported())
	}
}

// TestARowWithAGroupHardwareAddressIsNoDevice gives a sweep a neighbour
// table as a system keeps it: beside the rows of two devices, a row for the
// network's broadcast address and one for a multicast address, each with
// the group hardware address the system sends to. No device holds such an
// address, so the two are reported as addresses nothing was learned of, the
// devices are found as ever, and the search for IPv6 devices does not take
// the all-nodes group's own row for a neighbour.
func TestARowWithAGroupHardwareAddressIsNoDevice(t *testing.T) {
	table := []Entry{
		dated("192.168.1.7", "00:00:5e:00:53:07", 0),
		dated("192.168.1.255", "ff:ff:ff:ff:ff:ff", 0),
		dated("192.168.1.9", "01:00:5e:00:00:fb", 0),
		resolved("192.168.1.8", "00:00:5e:00:53:08"),
		dated("fe80::fb%en0", "33:33:00:00:00:fb", 0),
	}
	for _, entry := range table {
		if wantGroup := entry.Hardware[0]&groupBit != 0; entry.Group() != wantGroup {
			t.Errorf("Group() of %s = %v, want %v", entry.Hardware, entry.Group(), wantGroup)
		}
	}
	if (Entry{}).Group() {
		t.Error("a row with no hardware address is not a group's")
	}

	f := newFakeEngine(t, Config{}, table)
	findings := f.Sweep(context.Background(), Request{Targets: targets("192.168.1.7", "192.168.1.8", "192.168.1.9"), Wait: time.Millisecond})
	if len(findings) != 3 {
		t.Fatalf("%d findings, want 3", len(findings))
	}
	if n := findings[0].Neighbour; !findings[0].Up || n == nil || n.HardwareAddress != "00:00:5e:00:53:07" {
		t.Errorf("the device that answered: %+v with %+v, want it up with its hardware address", findings[0], n)
	}
	if n := findings[1].Neighbour; findings[1].Up || n == nil || n.HardwareAddress != "00:00:5e:00:53:08" {
		t.Errorf("the device held from earlier: %+v with %+v, want it down with its hardware address", findings[1], n)
	}
	if findings[2].Up || findings[2].Neighbour != nil {
		t.Errorf("the address with a multicast hardware address: %+v with %+v, want nothing learned of it", findings[2], findings[2].Neighbour)
	}

	search := newFakeEngine(t, Config{}, table)
	if found := search.Multicast(context.Background(), time.Millisecond, nil).Found; len(found) != 0 {
		t.Errorf("the search for IPv6 devices found %v, want none: the one IPv6 row is a multicast group's", found)
	}
}
