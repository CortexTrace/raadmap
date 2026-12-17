package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/scan"
)

// portLog is a packet transport that writes down where every TCP segment,
// UDP datagram and SCTP packet it is handed would go, as "tcp 80", and
// answers nothing. It lets a test see every port a packet run chose.
type portLog struct {
	mu   sync.Mutex
	sent []string
}

// Local implements packet.Transport.
func (l *portLog) Local(netip.Addr) (netip.AddrPort, error) { return scriptedLocal, nil }

// Close implements packet.Transport.
func (l *portLog) Close() error { return nil }

// SendTCP implements packet.Transport.
func (l *portLog) SendTCP(_ netip.Addr, segment []byte) error {
	return l.SendIP(netip.Addr{}, packet.ProtoTCP, 0, segment)
}

// SendIP implements packet.Transport.
func (l *portLog) SendIP(_ netip.Addr, proto, _ uint8, payload []byte) error {
	name := map[uint8]string{packet.ProtoTCP: "tcp", packet.ProtoUDP: "udp", packet.ProtoSCTP: "sctp"}[proto]
	if name == "" || len(payload) < 4 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent = append(l.sent, fmt.Sprintf("%s %d", name, int(payload[2])<<8|int(payload[3])))
	return nil
}

// ports returns what was sent, each destination once.
func (l *portLog) ports() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := slices.Clone(l.sent)
	slices.Sort(out)
	return slices.Compact(out)
}

// TestThePacketDefaultOfDiscoveryLeavesExcludedPortsAlone holds the methods
// RaadMap chooses for a packet run that named none to --exclude-ports: no
// SYN and no ACK goes to an excluded port.
func TestThePacketDefaultOfDiscoveryLeavesExcludedPortsAlone(t *testing.T) {
	p := plan(t, "--exclude-ports", "80,443", "-p", "22", "192.0.2.7")
	choosePacketDiscovery(p, nil, func(func(packet.Reply)) (packet.Transport, error) { return &portLog{}, nil })
	if !p.Scan.Discovers(1) && len(p.Scan.Probes) == 0 {
		t.Fatal("the packet default was not chosen")
	}
	if slices.Contains(p.Scan.DiscoveryPorts, 80) || slices.Contains(p.Scan.DiscoveryPorts, 443) {
		t.Errorf("discovery ports %v include an excluded port", p.Scan.DiscoveryPorts)
	}
	for _, probe := range p.Scan.Probes {
		if probe.Kind == scan.ProbeACK {
			t.Errorf("an ACK probe to %v is left although port 80 is excluded", probe.Ports)
		}
	}
}

// runLogged runs the command against loopback with the port log as its
// packet transport, and returns the exit code, standard error and the log.
func runLogged(t *testing.T, args ...string) (int, string, []string) {
	t.Helper()
	wire := &portLog{}
	m := thisMachine
	m.transport = func(func(packet.Reply)) (packet.Transport, error) { return wire, nil }
	var stdout, stderr bytes.Buffer
	all := append([]string{"--timeout", "100ms", "--retries", "0", "-n", "--no-vuln"}, args...)
	code := runOn(m, append(all, "127.0.0.1"), strings.NewReader(""), &stdout, &stderr)
	return code, stderr.String(), wire.ports()
}

// TestADiscoveryProbeLeavesExcludedPortsAlone holds the named methods of
// host discovery by packet to --exclude-ports: the excluded ports are left
// out of each, a method left with none is refused before anything is sent,
// and the datagram a UDP scan adds for itself is not added on an excluded
// port.
func TestADiscoveryProbeLeavesExcludedPortsAlone(t *testing.T) {
	for _, c := range []struct {
		option, exclude, phrase string
	}{
		{"-PA40101", "40101", "-PA"},
		{"-PY40102", "40102", "-PY"},
		{"-PU", "U:33434", "-PU"},
		{"-PA", "T:80", "-PA"},
	} {
		code, stderr, sent := runLogged(t, "-sS", "-p", "40100", c.option, "--exclude-ports", c.exclude)
		if code != exitUsage || !strings.Contains(stderr, c.phrase) || !strings.Contains(stderr, "--exclude-ports") {
			t.Errorf("%s with --exclude-ports %s: exit %d, %q", c.option, c.exclude, code, stderr)
		}
		if len(sent) > 0 {
			t.Errorf("%s with --exclude-ports %s: a refused run sent %v", c.option, c.exclude, sent)
		}
	}
	code, stderr, sent := runLogged(t, "-sS", "-p", "40100", "-PA40100,40101", "--exclude-ports", "40101")
	if code != exitOK || slices.Contains(sent, "tcp 40101") || !slices.Contains(sent, "tcp 40100") {
		t.Errorf("-PA with one of its ports excluded: exit %d, sent %v: %s", code, sent, stderr)
	}
	p := plan(t, "-sU", "-p", "53", "--exclude-ports", "U:33434", "192.0.2.7")
	if slices.ContainsFunc(p.Scan.Probes, func(probe scan.Probe) bool { return probe.Kind == scan.ProbeUDP }) {
		t.Errorf("the datagram of a UDP scan was added on an excluded port: %+v", p.Scan.Probes)
	}
}

// TestFixedPortsOfThePacketScansAvoidExcludedPorts holds the ports the IP
// protocol scan and the route trace choose for themselves to
// --exclude-ports: an excluded one is replaced by the next port that is not
// excluded.
func TestFixedPortsOfThePacketScansAvoidExcludedPorts(t *testing.T) {
	code, stderr, sent := runLogged(t, "-sO", "-Pn", "-p", "6,17,132", "--exclude-ports", "80,33434")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, excluded := range []string{"tcp 80", "udp 33434", "sctp 80"} {
		if slices.Contains(sent, excluded) {
			t.Errorf("the protocol scan sent to %s, an excluded port (sent %v)", excluded, sent)
		}
	}
	if !strings.Contains(stderr, "TCP port 81, UDP port 33435 and SCTP port 81") {
		t.Errorf("the run did not say where its fixed probes went: %q", stderr)
	}
	for _, next := range []string{"tcp 81", "udp 33435", "sctp 81"} {
		if !slices.Contains(sent, next) {
			t.Errorf("the protocol scan did not send to %s, the next port (sent %v)", next, sent)
		}
	}
	// A host found by a UDP port that answered gives the trace no lead,
	// so it falls back to the port of its own choosing.
	code, stderr, sent = runLogged(t, "-sU", "-Pn", "-p", udpStandIn(t, "hello"), "--traceroute", "--exclude-ports", "U:33434")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if slices.Contains(sent, "udp 33434") || !slices.Contains(sent, "udp 33435") {
		t.Errorf("the route trace with UDP 33434 excluded sent %v", sent)
	}
}
