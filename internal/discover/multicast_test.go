package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/realnet"
)

// addrs parses addresses for a test.
func addrs(texts ...string) []netip.Addr {
	out := make([]netip.Addr, len(texts))
	for i, text := range texts {
		out[i] = netip.MustParseAddr(text)
	}
	return out
}

// TestMulticastFindsIPv6Devices checks the all-nodes query: the devices
// that answer and the IPv6 neighbours the system already knows become
// targets, this machine does not, and a neighbour on no attached network is
// counted and left out.
func TestMulticastFindsIPv6Devices(t *testing.T) {
	table := []Entry{
		resolved("fe80::7%en0", "00:00:5e:00:53:07"),
		resolved("fd00:db8::8", "00:00:5e:00:53:08"),
		resolved("2001:db8::9", "00:00:5e:00:53:09"),
		resolved("192.168.1.9", "00:00:5e:00:53:09"),
		{Addr: netip.MustParseAddr("fe80::a%en0"), Interface: "en0"},
		{Addr: netip.MustParseAddr("fe80::b%en1"), Hardware: mac("00:00:5e:00:53:0b"), Interface: "en1"},
	}
	e := newFakeEngine(t, Config{}, table)
	e.echo.groupReplies = []echoReply{
		{from: netip.MustParseAddr("fe80::1%en0"), latency: 2 * time.Millisecond},
		{from: netip.MustParseAddr("fe80::2"), latency: 4 * time.Millisecond},
		{from: netip.MustParseAddr("fe80::42%en0"), latency: time.Millisecond},
	}
	paced := 0
	got := e.Multicast(context.Background(), time.Second, func(context.Context) error { paced++; return nil })
	if want := addrs("fd00:db8::8", "fe80::1%en0", "fe80::2%en0", "fe80::7%en0"); !slices.Equal(got.Found, want) {
		t.Errorf("found %v, want %v", got.Found, want)
	}
	if got.Elsewhere != 1 || got.Public != 0 {
		t.Errorf("left out %d elsewhere and %d public, want the one neighbour on no attached network", got.Elsewhere, got.Public)
	}
	if want := addrs("ff02::1%en0"); !slices.Equal(e.echo.groups, want) || paced != 1 {
		t.Errorf("asked %v with %d wait(s) for the pace, want one request to the all-nodes group of en0", e.echo.groups, paced)
	}

	// The sweep that follows knows who answered, and sends them nothing.
	findings := e.Sweep(context.Background(), Request{Targets: targets("fe80::2%en0", "fe80::7%en0"), Echo: true})
	if got := methodsOf(findings[0]); !slices.Equal(got, []string{output.MethodMulticast}) || findings[0].Latency != 4*time.Millisecond || !findings[0].Up {
		t.Errorf("a device that answered the group: %v, %+v", got, findings[0])
	}
	if e.echo.sentTo("fe80::2%en0") != 0 || e.echo.sentTo("fe80::7%en0") != 1 {
		t.Error("only the device that had not answered the group is sent an echo request of its own")
	}
}

// TestMulticastLeavesAnInterfaceNoSweepCoversAlone checks that an interface
// is asked only when it carries a network a sweep covers unasked, or was
// named: one with nothing but a link-local address, and one whose other
// networks hold public addresses only, are left alone.
func TestMulticastLeavesAnInterfaceNoSweepCoversAlone(t *testing.T) {
	networks := []Network{
		{Interface: "awdl0", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::1%awdl0")},
		{Interface: "en1", Prefix: netip.MustParsePrefix("192.168.7.0/24"), Local: netip.MustParseAddr("192.168.7.2")},
		{Interface: "lo0", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::1%lo0"), Loopback: true},
		{Interface: "en2", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::1%en2")},
		{Interface: "en2", Prefix: netip.MustParsePrefix("203.0.113.0/24"), Local: netip.MustParseAddr("203.0.113.9")},
		{Interface: "en2", Prefix: netip.MustParsePrefix("2001:db8::/64"), Local: netip.MustParseAddr("2001:db8::9")},
	}
	e := newFakeEngine(t, Config{Networks: networks})
	if got := e.Multicast(context.Background(), time.Second, nil); len(got.Found) != 0 || len(e.echo.groups) != 0 || e.table.reads != 0 {
		t.Errorf("found %v, asked %v: an interface with only a link-local address, one with no IPv6, one of public addresses and the loopback are not asked", got.Found, e.echo.groups)
	}
	for _, c := range []struct {
		networks []Network
		want     string
	}{{networks[:1], "ff02::1%awdl0"}, {networks[3:], "ff02::1%en2"}} {
		named := newFakeEngine(t, Config{Networks: c.networks, Named: true})
		named.Multicast(context.Background(), time.Second, nil)
		if want := addrs(c.want); !slices.Equal(named.echo.groups, want) {
			t.Errorf("asked %v, want %v once the interface is named", named.echo.groups, want)
		}
	}
	// A unique local network beside the link-local one is a network a
	// sweep covers, so its interface is asked without being named.
	local := []Network{
		{Interface: "en3", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::1%en3")},
		{Interface: "en3", Prefix: netip.MustParsePrefix("fd00:db8::/64"), Local: netip.MustParseAddr("fd00:db8::9")},
	}
	unnamed := newFakeEngine(t, Config{Networks: local})
	unnamed.Multicast(context.Background(), time.Second, nil)
	if want := addrs("ff02::1%en3"); !slices.Equal(unnamed.echo.groups, want) {
		t.Errorf("asked %v, want %v", unnamed.echo.groups, want)
	}
}

// TestMulticastPassesOverEntriesSetByHand checks the IPv6 neighbours taken
// from the table: an entry an administrator set by hand says nothing about
// whether its device is there, so it does not become an address of the
// sweep, while a neighbour the system resolved for itself on the same link
// does.
func TestMulticastPassesOverEntriesSetByHand(t *testing.T) {
	setByHand := resolved("fe80::c%en0", "00:00:5e:00:53:0c")
	setByHand.Permanent = true
	e := newFakeEngine(t, Config{}, []Entry{setByHand, resolved("fe80::7%en0", "00:00:5e:00:53:07")})
	got := e.Multicast(context.Background(), time.Second, nil)
	if want := addrs("fe80::7%en0"); !slices.Equal(got.Found, want) {
		t.Errorf("found %v, want %v: an entry set by hand is no sign of a device", got.Found, want)
	}
	if got.Elsewhere != 0 || got.Public != 0 {
		t.Errorf("counted %d elsewhere and %d public; an entry set by hand is passed over, not counted", got.Elsewhere, got.Public)
	}
}

func TestMulticastWithoutEchoStillReadsTheTable(t *testing.T) {
	e := newFakeEngine(t, Config{}, []Entry{resolved("fe80::7%en0", "00:00:5e:00:53:07")})
	e.echo.refuses = true
	got := e.Multicast(context.Background(), time.Second, nil)
	if want := addrs("fe80::7%en0"); !slices.Equal(got.Found, want) || len(e.echo.groups) != 0 {
		t.Errorf("found %v, asked %v", got.Found, e.echo.groups)
	}
}

// TestMulticastKeepsToAttachedNetworks is the guard against an answer, or a
// neighbour entry, that names an address this machine has no network for.
// Whoever answers the all-nodes group chooses the address the answer comes
// from; such an address must never become a target, because a run that
// names the neighbour methods refuses a target that is not attached, and
// one device on the link could then stop every run. Each is counted
// instead.
func TestMulticastKeepsToAttachedNetworks(t *testing.T) {
	networks := append(testNetworks(),
		Network{Interface: "en0", Prefix: netip.MustParsePrefix("2001:db8:1::/64"), Local: netip.MustParseAddr("2001:db8:1::42")})
	table := []Entry{
		// A unique local address of a block this machine holds no address in.
		resolved("fd00:1::5", "00:00:5e:00:53:05"),
		// A public address on an attached network: left out, to be named.
		resolved("2001:db8:1::6", "00:00:5e:00:53:06"),
		// A public address on no attached network.
		resolved("2001:db8:2::7", "00:00:5e:00:53:07"),
		resolved("fd00:db8::8", "00:00:5e:00:53:08"),
	}
	e := newFakeEngine(t, Config{Networks: networks}, table)
	e.echo.groupReplies = []echoReply{
		{from: netip.MustParseAddr("fd12:3456::1")},
		// Link-local by its first ten bits, yet outside the block of the
		// interface (fe80::/64).
		{from: netip.MustParseAddr("fe80:1::1%en0")},
		{from: netip.MustParseAddr("fe80::1%en0")},
	}
	got := e.Multicast(context.Background(), time.Second, nil)
	if want := addrs("fd00:db8::8", "fe80::1%en0"); !slices.Equal(got.Found, want) {
		t.Errorf("found %v, want %v: only addresses on an attached network", got.Found, want)
	}
	for _, addr := range got.Found {
		if !e.Attached(addr) {
			t.Errorf("%s was returned for the sweep, and is on no attached network", addr)
		}
	}
	if got.Elsewhere != 4 || got.Public != 1 {
		t.Errorf("left out %d elsewhere and %d public, want 4 and 1", got.Elsewhere, got.Public)
	}
	// An answer that was left out leaves nothing behind for a later sweep.
	if _, remembered := e.multicastAnswer(netip.MustParseAddr("fd12:3456::1")); remembered {
		t.Error("the answer of an address on no attached network was remembered")
	}
	if _, remembered := e.multicastAnswer(netip.MustParseAddr("fe80::1%en0")); !remembered {
		t.Error("the answer of a device that was kept was not remembered for the sweep")
	}
}

// TestCollectRepliesStopsAtItsRoom checks the bound on the answers to one
// request to a group: a device may send as many as it likes, from as many
// addresses as it can make up, and no more than echoGatherRoom are taken.
func TestCollectRepliesStopsAtItsRoom(t *testing.T) {
	sent := time.Now()
	answers := make(chan echoReply)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case answers <- echoReply{from: netip.MustParseAddr("fe80::1%en0"), arrived: sent.Add(time.Millisecond)}:
			case <-stop:
				return
			}
		}
	}()
	replies := collectReplies(context.Background(), answers, sent, time.Minute)
	if len(replies) != echoGatherRoom {
		t.Fatalf("%d answers taken from a device that never stops answering, want %d", len(replies), echoGatherRoom)
	}
	if replies[0].latency != time.Millisecond {
		t.Errorf("latency = %s, want the time between the request and the answer", replies[0].latency)
	}

	// With no flood, the wait ends the collecting, and so does the caller.
	if got := collectReplies(context.Background(), nil, sent, time.Millisecond); len(got) != 0 {
		t.Errorf("%d answers from a silent group", len(got))
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if got := collectReplies(ended, nil, sent, time.Minute); len(got) != 0 {
		t.Errorf("%d answers after the caller stopped", len(got))
	}
}

// allNodesInterfaceEnv names an environment variable that, when set, names
// the interface TestGatherCollectsEveryAnswer asks on in place of the
// loopback interface. It is for a system whose loopback interface carries
// no IPv6 link-local address (Linux): name an interface that leads nowhere,
// such as a dummy interface made for the test, on which only this machine
// can answer. The test then insists on an answer.
const allNodesInterfaceEnv = "RAADMAP_TEST_ALL_NODES_INTERFACE"

// TestGatherCollectsEveryAnswer sends the all-nodes request through the
// system's own unprivileged socket on an interface only this machine is on,
// where the system lets it: the loopback interface, or the one
// allNodesInterfaceEnv names. It checks what the rest of the package
// builds on: an answer to a request sent to the group is delivered,
// although it comes from an address the request was not sent to, and a
// link-local answer says which interface it arrived on.
func TestGatherCollectsEveryAnswer(t *testing.T) {
	iface, named := os.LookupEnv(allNodesInterfaceEnv)
	if !named {
		networks, err := SystemNetworks()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range networks {
			if n.Loopback && n.Prefix.Addr().Is6() && n.Prefix.Addr().IsLinkLocalUnicast() {
				iface = n.Interface
			}
		}
		if iface == "" {
			t.Skipf("the loopback interface has no IPv6 link-local address to ask from; name an interface that leads nowhere in %s to run this test", allNodesInterfaceEnv)
		}
	}
	if named {
		// Whoever names the interface answers for it leading nowhere.
		realnet.LeadsNowhere(t, iface)
	}
	p := echoOrSkip(t, loopback6)
	replies := p.gather(context.Background(), allNodes.WithZone(iface), 300*time.Millisecond)
	t.Logf("%d answer(s) from the all-nodes group of %s", len(replies), iface)
	if named && len(replies) == 0 {
		t.Errorf("no answer on %s, where this machine itself is a node of the group", iface)
	}
	for _, reply := range replies {
		if !reply.from.Is6() || reply.latency <= 0 {
			t.Errorf("answer = %+v", reply)
		}
		if reply.from.IsLinkLocalUnicast() && reply.from.Zone() != iface {
			t.Errorf("the answer from %s does not name %s, the interface it arrived on", reply.from, iface)
		}
		if reply.iface != iface {
			t.Errorf("the socket said the answer from %s arrived on %q, want %s", reply.from, reply.iface, iface)
		}
	}
}

// loopbackInterface names this machine's loopback interface.
func loopbackInterface(t *testing.T) string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			return iface.Name
		}
	}
	t.Skip("this machine has no loopback interface")
	return ""
}

// TestTheSocketSaysWhereAnAnswerWithNoZoneArrived checks, through the
// system's own unprivileged socket, the one thing fromLink cannot learn
// from an address: on which interface an answer came in when its sender's
// address is not link-local and so carries no zone. The loopback address is
// such an address, and its answer arrives on the loopback interface.
func TestTheSocketSaysWhereAnAnswerWithNoZoneArrived(t *testing.T) {
	want := loopbackInterface(t)
	p := echoOrSkip(t, loopback6)
	replies := p.gather(context.Background(), loopback6, 300*time.Millisecond)
	if len(replies) != 1 {
		t.Fatalf("%d answers from this machine's own loopback address, want one", len(replies))
	}
	reply := replies[0]
	if reply.from != loopback6 {
		t.Fatalf("the answer came from %s, want %s, which names no interface", reply.from, loopback6)
	}
	if reply.iface != want {
		t.Errorf("the socket said the answer arrived on %q, want the loopback interface %s", reply.iface, want)
	}
}

// TestAnAnswerFromAnotherLinkIsIgnored guards the rule for which links are
// questioned against the answers themselves. The request went out on en0;
// an answer that arrived on en1, a link of public addresses that is asked
// only when it is named, must not put a device of en1 among the targets,
// where a sweep would go on to send to it.
func TestAnAnswerFromAnotherLinkIsIgnored(t *testing.T) {
	networks := append(testNetworks(),
		Network{Interface: "en1", Prefix: netip.MustParsePrefix("203.0.113.0/28"), Local: netip.MustParseAddr("203.0.113.9")},
		Network{Interface: "en1", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::4%en1")})
	e := newFakeEngine(t, Config{Networks: networks})
	e.echo.groupReplies = []echoReply{
		{from: netip.MustParseAddr("fe80::5%en1")},
		{from: netip.MustParseAddr("fe80::1%en0")},
		{from: netip.MustParseAddr("fd00:db8::8%en0")},
	}
	got := e.Multicast(context.Background(), time.Second, nil)
	if want := addrs("fd00:db8::8", "fe80::1%en0"); !slices.Equal(got.Found, want) {
		t.Errorf("found %v, want %v: the answer that arrived on en1 is not from the link that was asked", got.Found, want)
	}
	if want := addrs("ff02::1%en0"); !slices.Equal(e.echo.groups, want) {
		t.Errorf("asked %v, want %v", e.echo.groups, want)
	}
	if e.echo.groupReplies[0].from != netip.MustParseAddr("fe80::5%en1") {
		t.Error("the answers handed to the engine were changed in place")
	}
}

// TestAnAnswerIsPlacedByTheInterfaceTheSocketNames covers the answers the
// zone of an address cannot place: those from an address that is not
// link-local. The socket says on which interface each arrived, and one that
// came in on a link that was not asked is ignored like any other stray,
// although its address is on a network of the link that was asked.
func TestAnAnswerIsPlacedByTheInterfaceTheSocketNames(t *testing.T) {
	networks := append(testNetworks(),
		Network{Interface: "en1", Prefix: netip.MustParsePrefix("203.0.113.0/28"), Local: netip.MustParseAddr("203.0.113.9")},
		Network{Interface: "en1", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::4%en1")})
	e := newFakeEngine(t, Config{Networks: networks})
	e.echo.groupReplies = []echoReply{
		{from: netip.MustParseAddr("fd00:db8::5"), iface: "en1"},
		{from: netip.MustParseAddr("fd00:db8::6"), iface: "en0"},
		// A system that names no interface: the answer is not known to be
		// a stray, and is kept.
		{from: netip.MustParseAddr("fd00:db8::7")},
		// The socket and the zone disagree: either is enough to leave the
		// answer out.
		{from: netip.MustParseAddr("fe80::8%en0"), iface: "en1"},
		{from: netip.MustParseAddr("fe80::9"), iface: "en0"},
	}
	got := e.Multicast(context.Background(), time.Second, nil)
	if want := addrs("fd00:db8::6", "fd00:db8::7", "fe80::9%en0"); !slices.Equal(got.Found, want) {
		t.Errorf("found %v, want %v: the two answers the socket placed on en1 are not from the link that was asked", got.Found, want)
	}
	if got.Elsewhere != 0 || got.Public != 0 {
		t.Errorf("counted %d elsewhere and %d public; a stray is ignored, not counted among the addresses left out", got.Elsewhere, got.Public)
	}
	if !slices.ContainsFunc(e.logs, func(format string) bool { return strings.Contains(format, "arrived on another interface") }) {
		t.Errorf("messages = %q, want the strays remarked on", e.logs)
	}
}

// TestMulticastNotesATableItCouldNotRead checks the search for IPv6 devices
// when the neighbour table cannot be read. The devices that answered the
// all-nodes query are still returned; the ones the system already knew of
// cannot be added, so the run is short of devices it would have found. The
// person running the scan is told so in a note (Config.Notef), not in a
// message only someone who asked to hear more is shown (Config.Logf), and
// the failure is kept for the report of the run.
func TestMulticastNotesATableItCouldNotRead(t *testing.T) {
	e := newFakeEngine(t, Config{}, []Entry{resolved("fe80::7%en0", "00:00:5e:00:53:07")})
	broken := errors.New("no table in this test")
	e.table.err = broken
	e.echo.groupReplies = []echoReply{{from: netip.MustParseAddr("fe80::1%en0"), latency: time.Millisecond}}
	got := e.Multicast(context.Background(), time.Second, nil)
	if want := addrs("fe80::1%en0"); !slices.Equal(got.Found, want) {
		t.Errorf("found %v, want %v: the device that answered, without the one only the table knows", got.Found, want)
	}
	const begins = "The neighbour table could not be read, so the IPv6 devices this system already knew of are not looked for"
	if len(e.notes) != 1 || !strings.HasPrefix(e.notes[0], begins) || !strings.HasSuffix(e.notes[0], "no table in this test") {
		t.Errorf("notes = %q, want one that begins %q and gives the reason", e.notes, begins)
	}
	for _, message := range e.logs {
		if strings.Contains(message, "could not be read") {
			t.Errorf("the failure was sent to Logf (%q), which is shown only to someone who asked to hear more", message)
		}
	}
	reading := e.TableReading()
	if !errors.Is(reading.SearchFailure, broken) || reading.SweepFailure != nil {
		t.Errorf("TableReading() = %+v, want the failure kept for the report as the search's, and no sweep's", reading)
	}
	if want := []output.Caveat{output.IPv6SearchTableUnread(broken.Error())}; !slices.Equal(reading.Caveats(), want) {
		t.Errorf("caveats = %+v, want %+v", reading.Caveats(), want)
	}
}
