//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/cortextrace/raadmap/internal/realnet"
)

// The names the net package gives the raw sockets of the TCP protocol.
const (
	networkTCP4 = "ip4:tcp"
	networkTCP6 = "ip6:tcp"
)

// discardPort is the port of the datagram socket Local connects to learn
// which address the system would send from. Nothing is sent to it: a
// datagram socket that is connected and never written to puts no packet on
// the network. The number is that of the discard service (RFC 863).
const discardPort = 9

// readBufferBytes is the size asked of the system for the buffer of a
// socket that reads replies, so that a burst of answers is not lost while
// the program is busy. The system may give less.
const readBufferBytes = 4 << 20

// sender is the part of the transport that is the same on every system it
// is offered on: one raw socket of the TCP protocol for each address
// family, and one local port set aside for each. A raw socket of another
// protocol, or of a fixed hop count, is opened the first time a packet
// needs one (see socket).
//
// The program writes a TCP segment to the socket and the kernel adds the IP
// header, chooses the route and the source address, and sends. That keeps
// the IP header out of RaadMap's hands, where the systems differ most (the
// byte order of two of its fields, for one, on the BSD family).
//
// The local port is set aside by binding an ordinary TCP socket and an
// ordinary UDP socket to it and never connecting, listening or reading:
// while the scan runs, the system gives that port to no other program, so
// no connection or datagram of this machine can be taken for a reply to a
// probe or be disturbed by one, and a datagram a target sends back to it
// draws no "port unreachable" from this machine.
type sender struct {
	family4, family6 family
	// sources remembers the address segments to each destination leave
	// from, by destination (netip.Addr to netip.Addr).
	sources sync.Map
	// mu guards extra, the sockets opened for other protocols and hop
	// counts.
	mu    sync.Mutex
	extra map[socketKey]*net.IPConn
	// listen, when set, is told the family and protocol of each packet
	// before it is sent, so that a system that reads replies from raw
	// sockets can open the one its answer would arrive on.
	listen func(v6 bool, proto uint8)
}

// socketKey names one raw socket of the sender: its address family, the
// protocol it sends and the hop count its packets leave with, zero for the
// system's own.
type socketKey struct {
	v6    bool
	proto uint8
	hops  uint8
}

// family is the socket and the port of one address family.
type family struct {
	// conn is the raw socket, or nil when the system has no such family.
	conn *net.IPConn
	// holder and udpHolder are the bound sockets that keep port for this
	// run, for TCP and for UDP. They are meaningful only when conn is set:
	// a family that never opened holds no socket, whatever number the
	// fields carry.
	holder, udpHolder int
	port              uint16
}

// openSender opens the raw sockets. IPv4 must open; IPv6 is left out on a
// machine that has none.
func openSender() (*sender, error) {
	s := &sender{}
	var err error
	if s.family4, err = openFamily(networkTCP4, unix.AF_INET); err != nil {
		return nil, err
	}
	if s.family6, err = openFamily(networkTCP6, unix.AF_INET6); err != nil {
		s.family6 = family{}
		if errors.Is(err, ErrPermission) {
			s.close()
			return nil, err
		}
	}
	return s, nil
}

// noSocket is returned in place of a socket that could not be opened.
const noSocket = -1

// openFamily opens the raw socket of one family and sets a port aside.
func openFamily(network string, domain int) (family, error) {
	conn, err := net.ListenIP(network, nil)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return family{}, fmt.Errorf("%w (%v)", ErrPermission, err)
		}
		return family{}, err
	}
	_ = conn.SetReadBuffer(readBufferBytes)
	var holder, udpHolder int
	var port uint16
	for range reserveTries {
		if holder, port, err = reservePort(domain, unix.SOCK_STREAM, 0); err != nil {
			break
		}
		if udpHolder, _, err = reservePort(domain, unix.SOCK_DGRAM, port); err == nil {
			return family{conn: conn, holder: holder, udpHolder: udpHolder, port: port}, nil
		}
		// Another program has the UDP port of that number: try another.
		_ = unix.Close(holder)
	}
	_ = conn.Close()
	return family{}, fmt.Errorf("packet: no local port could be set aside for both TCP and UDP: %w", err)
}

// reserveTries is how many ports the system is asked for before setting a
// port aside for both TCP and UDP is given up.
const reserveTries = 16

// reservePort binds a socket of the given family and type (a TCP stream
// or a UDP datagram socket) to want, or to a port the system chooses when
// want is zero, and returns the socket and the port. The socket is never
// used: it is held so the port stays this program's.
func reservePort(domain, kind int, want uint16) (holder int, port uint16, err error) {
	fd, err := unix.Socket(domain, kind, 0)
	if err != nil {
		return noSocket, 0, err
	}
	var bound unix.Sockaddr
	if domain == unix.AF_INET6 {
		// The port is held for IPv6 alone; IPv4 has a holder of its own.
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
		err = unix.Bind(fd, &unix.SockaddrInet6{Port: int(want)})
	} else {
		err = unix.Bind(fd, &unix.SockaddrInet4{Port: int(want)})
	}
	if err == nil {
		bound, err = unix.Getsockname(fd)
	}
	if err != nil {
		_ = unix.Close(fd)
		return noSocket, 0, err
	}
	switch name := bound.(type) {
	case *unix.SockaddrInet4:
		return fd, uint16(name.Port), nil
	case *unix.SockaddrInet6:
		return fd, uint16(name.Port), nil
	}
	_ = unix.Close(fd)
	return noSocket, 0, errors.New("packet: the system gave a bound socket no port")
}

// of returns the family an address belongs to.
func (s *sender) of(dst netip.Addr) (family, error) {
	if dst.Unmap().Is4() {
		return s.family4, nil
	}
	if s.family6.conn == nil {
		return family{}, errors.New("packet: this machine has no IPv6 to send from")
	}
	return s.family6, nil
}

// local returns the address and port segments to dst leave from. The
// address is the one the system's routing would choose, learnt by
// connecting a datagram socket to dst, which sends nothing.
func (s *sender) local(dst netip.Addr) (netip.AddrPort, error) {
	realnet.MayReach("packet: a TCP segment", dst)
	fam, err := s.of(dst)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if known, ok := s.sources.Load(dst); ok {
		return netip.AddrPortFrom(known.(netip.Addr), fam.port), nil
	}
	probe, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, discardPort)))
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer probe.Close()
	source := probe.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone("")
	s.sources.Store(dst, source)
	return netip.AddrPortFrom(source, fam.port), nil
}

// sendTCP writes one segment to the raw socket of dst's family.
func (s *sender) sendTCP(dst netip.Addr, segment []byte) error {
	realnet.MayReach("packet: a TCP segment", dst)
	fam, err := s.of(dst)
	if err != nil {
		return err
	}
	_, err = fam.conn.WriteToIP(segment, &net.IPAddr{IP: dst.Unmap().AsSlice(), Zone: dst.Zone()})
	return err
}

// sendIP writes one packet of any protocol to dst.
//
// An IPv4 packet is written whole, its IP header included, to the one
// socket that takes such packets (see sendIPv4). An IPv6 packet goes
// through the raw socket of its protocol and hop count, which the kernel
// adds the header to: IPv6 has no portable way to hand the kernel a whole
// header.
//
// Either way, a system that reads replies from raw sockets is first told
// which protocol to read (listen), so that an answer that comes back in
// the probe's own protocol is not missed.
func (s *sender) sendIP(dst netip.Addr, proto, hops uint8, payload []byte) error {
	realnet.MayReach("packet: an IP packet", dst)
	if proto == ProtoTCP && hops == 0 {
		return s.sendTCP(dst, payload)
	}
	if _, err := s.of(dst); err != nil {
		return err
	}
	v6 := !dst.Unmap().Is4()
	if s.listen != nil {
		s.listen(v6, proto)
	}
	if !v6 {
		return s.sendIPv4(dst, proto, hops, payload)
	}
	conn, err := s.socket(socketKey{v6: true, proto: proto, hops: hops})
	if err != nil {
		return err
	}
	_, err = conn.WriteToIP(payload, &net.IPAddr{IP: dst.AsSlice(), Zone: dst.Zone()})
	return err
}

// sendIPv4 writes one IPv4 packet, header and all, to the socket of
// protocol 255 with the header-included option set (raw(7), ip(4)).
//
// One socket serves every protocol and every time to live, which is set
// in each packet's own header. It also leaves this machine without a raw
// socket of the probe's protocol, which matters when the target is this
// machine: a kernel that knows no handler for a protocol answers "protocol
// unreachable" only when no raw socket of that protocol is open, and that
// answer is what an IP protocol scan reads. The kernel fills in the
// identification field, left at zero, and the header checksum.
func (s *sender) sendIPv4(dst netip.Addr, proto, hops uint8, payload []byte) error {
	conn, err := s.socket(socketKey{proto: rawProtocol})
	if err != nil {
		return err
	}
	local, err := s.local(dst)
	if err != nil {
		return err
	}
	header := IPv4Header{TTL: hops, Protocol: proto, Src: local.Addr(), Dst: dst.Unmap()}.Marshal(len(payload))
	if rawHeaderHostOrder {
		hostOrderFields(header)
	}
	_, err = conn.WriteToIP(append(header, payload...), &net.IPAddr{IP: dst.Unmap().AsSlice()})
	return err
}

// rawProtocol is the protocol number of the socket that takes whole IPv4
// packets: IPPROTO_RAW.
const rawProtocol = 255

// socket returns the raw socket of a key, opening it the first time. A
// socket of a fixed hop count has it set once, when it is opened, so no
// packet sent on another socket ever leaves with it. The socket of protocol
// 255 is given the header-included option. These sockets are only written
// to; their read buffer is kept to the least.
func (s *sender) socket(key socketKey) (*net.IPConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if conn := s.extra[key]; conn != nil {
		return conn, nil
	}
	network := "ip4:"
	if key.v6 {
		network = "ip6:"
	}
	conn, err := net.ListenIP(network+strconv.Itoa(int(key.proto)), nil)
	if err != nil {
		return nil, fmt.Errorf("packet: a raw socket of %s: %w", ProtoName(key.proto), err)
	}
	_ = conn.SetReadBuffer(writeOnlyBuffer)
	switch {
	case key.hops != 0:
		err = setHops(conn, key.v6, key.hops)
	case !key.v6 && key.proto == rawProtocol:
		err = setOption(conn, unix.IPPROTO_IP, unix.IP_HDRINCL, 1)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if s.extra == nil {
		s.extra = make(map[socketKey]*net.IPConn)
	}
	s.extra[key] = conn
	return conn, nil
}

// writeOnlyBuffer is the read buffer asked for a raw socket that is only
// written to: the system hands it a copy of every packet of its protocol
// too, and nobody reads them.
const writeOnlyBuffer = 1

// hostOrderFields rewrites the total length and fragment fields of an IPv4
// header in the byte order of the machine, where the system wants them so
// in a header handed to it whole.
func hostOrderFields(header []byte) {
	for _, off := range []int{ipv4OffTotalLen, ipv4OffFragment} {
		value := binary.BigEndian.Uint16(header[off:])
		binary.NativeEndian.PutUint16(header[off:], value)
	}
}

// setOption sets one integer option of a socket.
func setOption(conn *net.IPConn, level, name, value int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var set error
	if err := raw.Control(func(fd uintptr) { set = unix.SetsockoptInt(int(fd), level, name, value) }); err != nil {
		return err
	}
	return set
}

// setHops sets the time to live, or the hop limit, of every packet a
// socket sends.
func setHops(conn *net.IPConn, v6 bool, hops uint8) error {
	level, name := unix.IPPROTO_IP, unix.IP_TTL
	if v6 {
		level, name = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	if err := setOption(conn, level, name, int(hops)); err != nil {
		return fmt.Errorf("packet: setting a hop count of %d: %w", hops, err)
	}
	return nil
}

// close releases the sockets and the ports.
func (s *sender) close() {
	for _, fam := range []family{s.family4, s.family6} {
		if fam.conn == nil {
			continue
		}
		_ = fam.conn.Close()
		_ = unix.Close(fam.holder)
		_ = unix.Close(fam.udpHolder)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.extra {
		_ = conn.Close()
	}
	s.extra = nil
}
