package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/discover/looptest"
	"github.com/cortextrace/raadmap/internal/output"
)

// The tests in this file send real datagrams and real echo requests, to
// this machine's own loopback addresses and nowhere else.

// Loopback addresses and how long a test waits for an answer on them.
var (
	loopback4 = netip.MustParseAddr("127.0.0.1")
	loopback6 = netip.MustParseAddr("::1")
)

const loopbackWait = time.Second

// closedPortAttempts is how many times a test that needs this machine to
// report a closed port tries, each time on a fresh port, before it asks
// whether the machine reports closed ports at all. A machine limits how many
// such reports it sends a second, and the tests of other packages, which
// run at the same time, use that allowance too.
const closedPortAttempts = 3

// closedUDPPort returns a loopback UDP port nothing listens on: it is taken
// and given back, so the system reports it closed.
func closedUDPPort(t *testing.T) uint16 {
	t.Helper()
	port, err := looptest.UnusedPort()
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// noClosedPortReport ends a test whose datagrams to closed loopback ports
// all went unanswered. It asks the machine, by a check that shares no code
// with the package under test, whether it reports a closed port: when it
// does, the package is at fault and the test fails; when it does not (a
// firewall in stealth mode, say), there is nothing to test and it skips.
func noClosedPortReport(t *testing.T, what string) {
	t.Helper()
	if looptest.ClosedPortReported(closedUDPPort(t), loopbackWait) {
		t.Fatalf("%s in %d attempts, although this machine does report a closed UDP port on its loopback address", what, closedPortAttempts)
	}
	t.Skipf("this machine does not report a closed UDP port on its loopback address (a firewall that drops the report, such as the stealth mode of macOS), so there is no answer to a datagram to test")
}

// TestKnockIsAnsweredByAClosedPort checks the ordinary case: the device is
// there and runs nothing on the port, and says so.
func TestKnockIsAnsweredByAClosedPort(t *testing.T) {
	for range closedPortAttempts {
		latency, answered := knock(context.Background(), loopback4, closedUDPPort(t), loopbackWait)
		if !answered {
			continue
		}
		if latency <= 0 || latency >= loopbackWait {
			t.Errorf("latency = %s", latency)
		}
		return
	}
	noClosedPortReport(t, "knock heard no answer from a closed port")
}

// TestKnockSendsOneEmptyDatagram listens where the datagram is sent and
// checks what arrives: one datagram, with nothing in it.
func TestKnockSendsOneEmptyDatagram(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback4.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.LocalAddr().(*net.UDPAddr).Port)
	const wait = 200 * time.Millisecond
	type received struct {
		size int
		err  error
	}
	got := make(chan received, 2)
	go func() {
		buffer := make([]byte, 64)
		for range 2 {
			_ = listener.SetReadDeadline(time.Now().Add(2 * wait))
			n, _, err := listener.ReadFromUDP(buffer)
			got <- received{size: n, err: err}
		}
	}()
	if _, answered := knock(context.Background(), loopback4, port, wait); answered {
		t.Error("a service that says nothing back was taken for an answer")
	}
	if first := <-got; first.err != nil || first.size != 0 {
		t.Errorf("the datagram that arrived: %d bytes, %v; want one empty datagram", first.size, first.err)
	}
	if second := <-got; second.err == nil {
		t.Errorf("a second datagram of %d bytes arrived; a knock sends one", second.size)
	}
}

// TestKnockHearsAServiceThatAnswers checks that a datagram in return counts
// as an answer too.
func TestKnockHearsAServiceThatAnswers(t *testing.T) {
	responder, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback4.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer responder.Close()
	go func() {
		buffer := make([]byte, 64)
		_, from, err := responder.ReadFromUDP(buffer)
		if err == nil {
			_, _ = responder.WriteToUDP([]byte("here"), from)
		}
	}()
	port := uint16(responder.LocalAddr().(*net.UDPAddr).Port)
	if _, answered := knock(context.Background(), loopback4, port, loopbackWait); !answered {
		t.Error("the responder's datagram was not taken for an answer")
	}
}

func TestKnockStopsWithItsContext(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback4.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	begun := time.Now()
	knock(ctx, loopback4, uint16(listener.LocalAddr().(*net.UDPAddr).Port), 5*time.Second)
	if took := time.Since(begun); took > time.Second {
		t.Errorf("a stopped knock still waited %s", took)
	}
}

// echoOrSkip returns an echoer, skipping the test on a system that does not
// let this user send echo requests to the given address.
func echoOrSkip(t *testing.T, addr netip.Addr) *echoer {
	t.Helper()
	p := newEchoer()
	t.Cleanup(func() { _ = p.close() })
	if !p.usable(addr) {
		t.Skipf("this system does not let this user send echo requests to %s: %v", addr, p.available(FamilyOf(addr)))
	}
	return p
}

func TestEchoIsAnsweredByThisMachine(t *testing.T) {
	for _, addr := range []netip.Addr{loopback4, loopback6} {
		t.Run(addr.String(), func(t *testing.T) {
			p := echoOrSkip(t, addr)
			latency, answered := p.ping(context.Background(), addr, loopbackWait)
			if !answered {
				t.Fatalf("no answer from %s", addr)
			}
			if latency <= 0 || latency >= loopbackWait {
				t.Errorf("latency = %s", latency)
			}
			// A second request must be matched to its own answer.
			if _, answered := p.ping(context.Background(), addr, loopbackWait); !answered {
				t.Error("the second request went unanswered")
			}
		})
	}
}

func TestEchoIsUnusableOnceClosed(t *testing.T) {
	p := echoOrSkip(t, loopback4)
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
	if _, answered := p.ping(context.Background(), loopback4, 100*time.Millisecond); answered {
		t.Error("a closed echoer still got an answer")
	}
	if p.usable(loopback4) || p.available(IPv4) == nil {
		t.Error("a closed echoer still says it can send")
	}
}

// loopbackEngine returns an Engine that may use only the loopback network,
// with its datagrams aimed at a port that is closed.
func loopbackEngine(t *testing.T) *Engine {
	t.Helper()
	networks, err := SystemNetworks()
	if err != nil {
		t.Fatal(err)
	}
	var loopback []Network
	for _, n := range networks {
		if n.Loopback {
			loopback = append(loopback, n)
		}
	}
	e := New(Config{Networks: loopback, Loopback: true})
	e.knockPort = closedUDPPort(t)
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// TestSweepFindsThisMachineByDatagram runs a whole sweep against the
// loopback address: the datagram is answered, and no hardware address is
// claimed for an address that has none.
func TestSweepFindsThisMachineByDatagram(t *testing.T) {
	for range closedPortAttempts {
		e := loopbackEngine(t)
		findings := e.Sweep(context.Background(), Request{
			Targets: []Target{{Addr: loopback4}}, Datagram: true, Wait: loopbackWait,
		})
		if len(findings) != 1 {
			t.Fatalf("%d findings for one target", len(findings))
		}
		f := findings[0]
		if !f.Up {
			continue
		}
		if f.Latency <= 0 || f.Neighbour == nil {
			t.Fatalf("finding = %+v", f)
		}
		if n := f.Neighbour; len(n.Methods) != 1 || n.Methods[0] != output.MethodDatagram || n.HardwareAddress != "" || n.Interface == "" {
			t.Errorf("neighbour = %+v, want found by datagram on the loopback interface, with no hardware address", n)
		}
		return
	}
	noClosedPortReport(t, "a sweep by datagram did not find this machine")
}

// TestEchoAvailabilityIsToldByFamily checks that the answer for one address
// family says nothing of the other: on a system that opens the IPv4 socket
// and refuses the IPv6 one, echo requests are available for IPv4 and not
// for IPv6. A run of IPv6 addresses that asked for echo requests by name
// would otherwise be accepted and then send none.
func TestEchoAvailabilityIsToldByFamily(t *testing.T) {
	refused := errors.New("the socket is refused in this test")
	p := newEchoer()
	// Both sockets count as tried, so nothing is opened: the IPv4 one
	// without an error, the IPv6 one with the system's refusal.
	p.v4 = echoSocket{tried: true}
	p.v6 = echoSocket{tried: true, err: refused}
	if err := p.available(IPv4); err != nil {
		t.Errorf("IPv4: %v, want echo requests available", err)
	}
	if err := p.available(IPv6); !errors.Is(err, refused) {
		t.Errorf("IPv6: %v, want the refusal of the IPv6 socket", err)
	}
	if p.usable(loopback6) || !p.usable(loopback4) {
		t.Error("usable must agree with available, family by family")
	}
	e := newFakeEngine(t, Config{})
	e.echo.refusesIPv6 = true
	if e.EchoError(IPv4) != nil || e.EchoError(IPv6) == nil {
		t.Errorf("the engine reports %v for IPv4 and %v for IPv6", e.EchoError(IPv4), e.EchoError(IPv6))
	}
	if FamilyOf(loopback4) != IPv4 || FamilyOf(loopback6) != IPv6 || IPv4.String() != "IPv4" || IPv6.String() != "IPv6" {
		t.Error("the families are misnamed")
	}
}

func TestSweepFindsThisMachineByEcho(t *testing.T) {
	e := loopbackEngine(t)
	if !e.echo.usable(loopback4) {
		t.Skipf("this system does not let this user send echo requests: %v", e.EchoError(IPv4))
	}
	findings := e.Sweep(context.Background(), Request{
		Targets: []Target{{Addr: loopback4}}, Echo: true, Datagram: true, Wait: loopbackWait,
	})
	f := findings[0]
	if !f.Up || f.Neighbour == nil || len(f.Neighbour.Methods) != 1 || f.Neighbour.Methods[0] != output.MethodEcho {
		t.Errorf("finding = %+v with neighbour %+v, want found by echo alone: one datagram an address a pass", f, f.Neighbour)
	}
}
