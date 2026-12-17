package scan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/ports"
)

// sentPorts is a packet transport that counts what reaches it.
type sentPorts struct{ count int }

func (s *sentPorts) Local(netip.Addr) (netip.AddrPort, error)      { return netip.AddrPort{}, nil }
func (s *sentPorts) SendTCP(netip.Addr, []byte) error              { s.count++; return nil }
func (s *sentPorts) SendIP(netip.Addr, uint8, uint8, []byte) error { s.count++; return nil }
func (s *sentPorts) Close() error                                  { return nil }

// TestTheSendingPointsRefuseAnExcludedPort holds the last checks of a
// scan to the run's exclusions: the packet transport refuses a segment,
// a datagram or an SCTP packet to an excluded port and passes the rest,
// the dialler opens no connection to one, and a port chosen by RaadMap
// moves to the next port that is not excluded.
func TestTheSendingPointsRefuseAnExcludedPort(t *testing.T) {
	sel, err := ports.ParseSelection("T:80,U:33434,S:80-81")
	if err != nil {
		t.Fatal(err)
	}
	excluded := sel.Excluded()
	wire := &sentPorts{}
	g := guardedTransport{Transport: wire, excluded: excluded}
	dst := netip.MustParseAddr("192.0.2.7")
	header := func(port int) []byte { return []byte{0x9c, 0x40, byte(port >> 8), byte(port)} }
	for _, c := range []struct {
		proto uint8
		port  int
		sent  bool
	}{
		{packet.ProtoTCP, 80, false}, {packet.ProtoTCP, 81, true},
		{packet.ProtoUDP, 33434, false}, {packet.ProtoUDP, 80, true},
		{packet.ProtoSCTP, 81, false}, {packet.ProtoICMP, 80, true},
	} {
		before := wire.count
		err := g.SendIP(dst, c.proto, 0, header(c.port))
		if sent := wire.count > before; sent != c.sent || (err != nil) == c.sent {
			t.Errorf("protocol %d port %d: sent %v, error %v", c.proto, c.port, sent, err)
		}
	}
	if err := g.SendTCP(dst, header(80)); !errors.Is(err, errExcludedPort) {
		t.Errorf("a segment to an excluded port: %v", err)
	}

	dialled := false
	s := &Scanner{cfg: Config{Excluded: excluded}}
	s.dialTCP = func(context.Context, string, time.Duration) (net.Conn, error) {
		dialled = true
		return nil, errors.New("closed")
	}
	if _, err := s.dialChecked(context.Background(), "192.0.2.7:80", time.Second); !errors.Is(err, errExcludedPort) || dialled {
		t.Errorf("a connection to an excluded port: error %v, dialled %v", err, dialled)
	}
	if out := classify(errExcludedPort, false); !out.unsent {
		t.Errorf("a connection refused for its port is not left untested: %+v", out)
	}

	tcp, udp, sctp := (Config{Excluded: excluded}).ProtocolPorts()
	if tcp != 81 || udp != 33435 || sctp != 82 {
		t.Errorf("ports chosen with 80, 33434 and 80-81 excluded: %d, %d, %d", tcp, udp, sctp)
	}
}
