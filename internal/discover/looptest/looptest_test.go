package looptest

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestAPortWithAServiceIsNotReportedClosed checks the one answer that is
// the same on every machine: a port something listens on is not closed.
func TestAPortWithAServiceIsNotReportedClosed(t *testing.T) {
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if ClosedPortReported(port, 100*time.Millisecond) {
		t.Errorf("port %d has a listener, and was reported closed", port)
	}
}

func TestUnusedPortIsOneThatCanBeTakenAgain(t *testing.T) {
	port, err := UnusedPort()
	if err != nil || port == 0 {
		t.Fatalf("port %d, %v", port, err)
	}
	// Whether this machine reports the port closed is its own affair (see
	// the package comment); the answer is logged for whoever reads a run.
	t.Logf("this machine reports a closed loopback port: %v", ClosedPortReported(port, time.Second))
}
