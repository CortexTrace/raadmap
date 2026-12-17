package scan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/ports"
)

// This file holds the run's port exclusions (Config.Excluded) at the
// places a scan sends: the packet transport, the connection dialler and
// the datagram exchange. The plan already leaves excluded ports out of
// every list it builds, and a method that chooses a port for itself picks
// one that is not excluded (freePort), so these checks are the last line:
// whatever path a future probe takes, it cannot reach an excluded port.

// errExcludedPort is returned for a segment, datagram or connection to a
// port the run excludes. Nothing is sent, and the port is left untested.
var errExcludedPort = errors.New("the port is excluded by --exclude-ports, so nothing was sent to it")

// freePort returns usual when the run does not exclude it for transport t,
// and otherwise the next port above it that is not excluded, counting on
// from port 1 after the last. It reports false when every port is
// excluded. A probe that sends to a port of RaadMap's own choosing (the IP
// protocol scan, a route trace with no lead) takes its port from here.
func freePort(excluded ports.Excluded, t ports.Transport, usual int) (int, bool) {
	for p := usual; p <= ports.MaxPort; p++ {
		if !excluded.Has(t, p) {
			return p, true
		}
	}
	for p := ports.MinPort; p < usual; p++ {
		if !excluded.Has(t, p) {
			return p, true
		}
	}
	return 0, false
}

// ProtocolPorts returns the ports the IP protocol scan and a route trace
// with no lead of its own send to: TCP and SCTP port 80 and UDP port
// 33434, each replaced by the next port the run does not exclude. A zero
// means every port of that transport is excluded.
func (c Config) ProtocolPorts() (tcp, udp, sctp int) {
	tcp, _ = freePort(c.Excluded, ports.TCP, protocolTCPPort)
	udp, _ = freePort(c.Excluded, ports.UDP, protocolUDPPort)
	sctp, _ = freePort(c.Excluded, ports.SCTP, protocolSCTPPort)
	return tcp, udp, sctp
}

// guardedTransport is a packet transport that refuses a TCP segment, UDP
// datagram or SCTP packet to a port the run excludes. Every packet of a
// scan leaves through it.
type guardedTransport struct {
	packet.Transport
	excluded ports.Excluded
}

// SendTCP implements packet.Transport.
func (g guardedTransport) SendTCP(dst netip.Addr, segment []byte) error {
	if g.refuses(packet.ProtoTCP, segment) {
		return errExcludedPort
	}
	return g.Transport.SendTCP(dst, segment)
}

// SendIP implements packet.Transport.
func (g guardedTransport) SendIP(dst netip.Addr, proto, hops uint8, payload []byte) error {
	if g.refuses(proto, payload) {
		return errExcludedPort
	}
	return g.Transport.SendIP(dst, proto, hops, payload)
}

// portsOfProtocol names the transport whose ports a protocol's header
// carries, and reports false for a protocol without ports.
var portsOfProtocol = map[uint8]ports.Transport{packet.ProtoTCP: ports.TCP, packet.ProtoUDP: ports.UDP, packet.ProtoSCTP: ports.SCTP}

// destinationPortEnd is where the destination port ends in a TCP, UDP or
// SCTP header, which all carry it in their third and fourth bytes.
const destinationPortEnd = 4

// refuses reports whether a packet of a protocol goes to an excluded port.
func (g guardedTransport) refuses(proto uint8, header []byte) bool {
	t, hasPorts := portsOfProtocol[proto]
	if !hasPorts || len(header) < destinationPortEnd {
		return false
	}
	return g.excluded.Has(t, int(header[2])<<8|int(header[3]))
}

// dialChecked opens a connection through the scanner's dialler unless the
// run excludes the port.
func (s *Scanner) dialChecked(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
	if _, port, err := net.SplitHostPort(address); err == nil {
		if n, err := strconv.Atoi(port); err == nil && s.cfg.Excluded.Has(ports.TCP, n) {
			return nil, errExcludedPort
		}
	}
	return s.dialTCP(ctx, address, timeout)
}
