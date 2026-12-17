package scan

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/targets"
)

// These tests send real datagrams, to this machine's loopback address
// alone. They show what the operating system tells an ordinary socket about
// a UDP port: an answer, the report that nothing listens there, or nothing.

// loopbackTimeout is the wait for an answer on the loopback interface.
const loopbackTimeout = 400 * time.Millisecond

// udpServer opens a UDP socket on a loopback port and hands every datagram
// it receives to handle, with the socket to answer through. It returns the
// port.
func udpServer(t *testing.T, handle func(conn *net.UDPConn, from *net.UDPAddr, data []byte)) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			handle(conn, from, append([]byte(nil), buf[:n]...))
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// closedUDPPort returns a loopback UDP port nothing listens on: one that
// was bound a moment ago and released.
func closedUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	conn.Close()
	return port
}

// loopbackPort is a loopback address with a port.
func loopbackPort(port int) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
}

// TestTheSystemReportsEachUDPOutcome asks three loopback ports through the
// system's own exchange: one that answers, one nothing listens on and one
// that listens and says nothing. It also checks that a datagram with
// nothing in it is really sent, and arrives empty.
func TestTheSystemReportsEachUDPOutcome(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var received [][]byte
	answering := udpServer(t, func(conn *net.UDPConn, from *net.UDPAddr, data []byte) {
		mu.Lock()
		received = append(received, data)
		mu.Unlock()
		_, _ = conn.WriteToUDP([]byte("pong"), from)
	})
	silent := udpServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})
	closed := closedUDPPort(t)

	answer, err := systemExchange(ctx, exchange{to: loopbackPort(answering), timeout: loopbackTimeout})
	if err != nil || string(answer) != "pong" {
		t.Fatalf("the answering port: %q, %v; want its answer", answer, err)
	}
	mu.Lock()
	if len(received) != 1 || len(received[0]) != 0 {
		t.Errorf("the server received %q, want one datagram with nothing in it", received)
	}
	mu.Unlock()

	_, err = systemExchange(ctx, exchange{to: loopbackPort(closed), timeout: loopbackTimeout})
	if got := classifyUDP(err, false); got.state != stateClosed || got.reason != output.ReasonPortUnreachable {
		t.Errorf("a port nothing listens on: %v, read as %s (%s); want closed, port-unreachable", err, stateName(got.state), got.reason)
	}

	begun := time.Now()
	_, err = systemExchange(ctx, exchange{to: loopbackPort(silent), payload: []byte("anyone?"), timeout: loopbackTimeout})
	if got := classifyUDP(err, false); got.state != stateOpenFiltered {
		t.Errorf("a silent port: %v, read as %s; want open|filtered", err, stateName(got.state))
	}
	if waited := time.Since(begun); waited < loopbackTimeout {
		t.Errorf("the silent port was given up on after %s, before the %s it is owed", waited, loopbackTimeout)
	}
}

// TestAnAnswerFromAnotherPortIsHeard covers a protocol that answers from a
// port of the server's choosing, as TFTP does: the answer must be heard
// although it does not come from the port asked, and a port nothing listens
// on must still be found closed.
func TestAnAnswerFromAnotherPortIsHeard(t *testing.T) {
	ctx := context.Background()
	elsewhere, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { elsewhere.Close() })
	asked := udpServer(t, func(_ *net.UDPConn, from *net.UDPAddr, _ []byte) {
		_, _ = elsewhere.WriteToUDP([]byte("from another port"), from)
	})

	answer, err := systemExchange(ctx, exchange{to: loopbackPort(asked), payload: []byte("read"), anyPort: true, timeout: loopbackTimeout})
	if err != nil || string(answer) != "from another port" {
		t.Errorf("an answer from another port: %q, %v; want it heard", answer, err)
	}
	if _, err := systemExchange(ctx, exchange{to: loopbackPort(asked), payload: []byte("read"), timeout: loopbackTimeout}); err == nil {
		t.Error("a socket connected to the port asked heard an answer from another port; the test proves nothing")
	}

	_, err = systemExchange(ctx, exchange{to: loopbackPort(closedUDPPort(t)), payload: []byte("read"), anyPort: true, timeout: loopbackTimeout})
	if got := classifyUDP(err, false); got.state != stateClosed {
		t.Errorf("a closed port asked for an answer from any port: %v, read as %s; want closed", err, stateName(got.state))
	}
}

// TestAStoppedExchangeReturnsAtOnce checks that stopping the scan ends a
// wait for an answer without the timeout running out.
func TestAStoppedExchangeReturnsAtOnce(t *testing.T) {
	silent := udpServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	begun := time.Now()
	_, err := systemExchange(ctx, exchange{to: loopbackPort(silent), timeout: 30 * time.Second})
	if err == nil || time.Since(begun) > 5*time.Second {
		t.Errorf("a stopped exchange returned %v after %s", err, time.Since(begun))
	}
	if got := classifyUDP(err, ctx.Err() != nil); !got.aborted {
		t.Errorf("a stopped exchange was read as %s, want aborted", stateName(got.state))
	}
}

// TestAUDPScanOfLoopback runs the whole scanner, with the system's own
// sockets, over three loopback ports and checks the states it reports.
func TestAUDPScanOfLoopback(t *testing.T) {
	answering := udpServer(t, func(conn *net.UDPConn, from *net.UDPAddr, _ []byte) {
		_, _ = conn.WriteToUDP([]byte("pong"), from)
	})
	silent := udpServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})
	closed := closedUDPPort(t)

	s, err := New(Config{Rate: testRate, Concurrency: 8, ConnectTimeout: loopbackTimeout, ProbeTimeout: loopbackTimeout, MaxRetries: 1})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	states := map[int]string{}
	target := targets.Target{Addr: netip.MustParseAddr("127.0.0.1")}
	stats := s.RunPorts(context.Background(), []targets.Target{target}, PortLists{UDP: []int{answering, silent, closed}}, func(r output.Record) {
		mu.Lock()
		defer mu.Unlock()
		states[r.Port] = r.State
	})
	if stats.UDP != (output.PortCounts{Open: 1, Closed: 1, OpenFiltered: 1}) {
		t.Fatalf("UDP counts = %+v, want one open, one closed and one open|filtered", stats.UDP)
	}
	if states[answering] != output.StateOpen || states[silent] != output.StateOpenFiltered {
		t.Errorf("records = %v, want port %d open and port %d open|filtered", states, answering, silent)
	}
	if _, listed := states[closed]; listed {
		t.Errorf("the closed port %d was listed without being asked for", closed)
	}
	if !stats.HostDetails[0].Up {
		t.Error("the host answered a datagram and reported a closed port, and is not up")
	}
}

// TestTheSystemReportsAClosedUDPPortOverIPv6 asks an IPv6 loopback port
// nothing listens on and one that answers. A machine with no IPv6 loopback
// address is skipped.
func TestTheSystemReportsAClosedUDPPortOverIPv6(t *testing.T) {
	loopback := netip.MustParseAddr("::1")
	server, err := net.ListenUDP("udp6", &net.UDPAddr{IP: loopback.AsSlice()})
	if err != nil {
		t.Skipf("no IPv6 loopback address on this machine: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			_, from, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = server.WriteToUDP([]byte("pong"), from)
		}
	}()
	free, err := net.ListenUDP("udp6", &net.UDPAddr{IP: loopback.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	closed := free.LocalAddr().(*net.UDPAddr).Port
	free.Close()

	open := netip.AddrPortFrom(loopback, uint16(server.LocalAddr().(*net.UDPAddr).Port))
	if answer, err := systemExchange(context.Background(), exchange{to: open, timeout: loopbackTimeout}); err != nil || string(answer) != "pong" {
		t.Errorf("the answering port: %q, %v", answer, err)
	}
	_, err = systemExchange(context.Background(), exchange{to: netip.AddrPortFrom(loopback, uint16(closed)), timeout: loopbackTimeout})
	if got := classifyUDP(err, false); got.state != stateClosed {
		t.Errorf("a closed port over IPv6: %v, read as %s; want closed", err, stateName(got.state))
	}
	_, err = systemExchange(context.Background(), exchange{to: netip.AddrPortFrom(loopback, uint16(closed)), anyPort: true, timeout: loopbackTimeout})
	if got := classifyUDP(err, false); got.state != stateClosed {
		t.Errorf("a closed port over IPv6, any port: %v, read as %s; want closed", err, stateName(got.state))
	}
}
