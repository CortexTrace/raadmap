package packet

import (
	"errors"
	"net/netip"
)

// Transport sends the segments of a scan and reads what comes back. The
// one RaadMap uses on a real network is made by Open; a test gives a scan
// one that exists only in memory.
type Transport interface {
	// Local returns the address and port a probe to dst leaves this
	// machine from. A scan needs both before it sends: they are part of
	// the checksum and of the flow its answer arrives on. The port is set
	// aside for the run for TCP and UDP alike, and serves as the source
	// port of an SCTP probe and the identifier of an ICMP query. It sends
	// nothing.
	Local(dst netip.Addr) (netip.AddrPort, error)
	// SendTCP sends one TCP segment, header and data, to dst. The segment's
	// checksum is the caller's to set, for the addresses Local gave; the
	// IP header is added on the way out.
	SendTCP(dst netip.Addr, segment []byte) error
	// SendIP sends one packet of any IP protocol to dst: payload is what
	// the IP header carries, complete with any checksum it needs, and the
	// IP header is added on the way out. hops is the time to live (the hop
	// limit in IPv6) the packet leaves with, or zero for the system's own;
	// a route is traced by raising it one hop at a time.
	SendIP(dst netip.Addr, proto, hops uint8, payload []byte) error
	// Close stops the reading and releases the sockets.
	Close() error
}

// ErrPermission is returned by Open when this program may not open the
// sockets a packet scan needs. PermissionHelp says what the system asks
// for.
var ErrPermission = errors.New("packet: this program may not open the sockets a packet scan needs")

// ErrUnsupported is returned by Open on a system RaadMap has no packet
// transport for.
var ErrUnsupported = errors.New("packet: RaadMap cannot send and read packets of its own on this system")
