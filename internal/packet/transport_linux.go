//go:build linux

package packet

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// The names the net package gives the raw sockets of the two ICMP
// protocols.
const (
	networkICMP4 = "ip4:icmp"
	networkICMP6 = "ip6:ipv6-icmp"
)

// errorPause is how long a reader waits after a failed read that was not
// the socket closing, so a fault that persists cannot spin a processor.
const errorPause = 10 * time.Millisecond

// maxPacketBytes is the largest IP packet there is, and so the most a
// single read of a raw socket can return.
const maxPacketBytes = 65535

// linuxTransport is the transport on Linux.
//
// Replies are read from raw IP sockets, not from a packet socket
// (AF_PACKET) on an interface. raw(7) says a raw socket of a protocol is
// handed a copy of every packet of that protocol the machine receives,
// TCP included, so the socket the probes are sent on is also where their
// answers arrive, and two more of the ICMP protocols bring the errors.
// Reading there has three advantages over a packet socket: the kernel has
// already found the IP packet in whatever frame carried it, so RaadMap
// reads no link layer and works the same over Ethernet, a tunnel and the
// loopback interface; one socket serves every interface, so a scan need
// not know which one a target is behind; and it asks for the capability
// the sending already needs (CAP_NET_RAW) and no other. Its cost is that
// the socket is handed every TCP packet this machine receives, which the
// exchange sorts through; the read buffer is enlarged for that.
type linuxTransport struct {
	*sender
	deliver func(Reply)
	// mu guards readSockets, the sockets that are only read (those of the two
	// ICMPs, then of UDP and SCTP once a probe of either is sent), and
	// listening, the protocols such a socket was opened for.
	mu          sync.Mutex
	readSockets []*net.IPConn
	listening   map[socketKey]bool
	readers     sync.WaitGroup
	closing     sync.Once
}

// Open opens the sockets of a packet scan and starts reading. Every packet
// read that could be a reply is passed to deliver, from several goroutines.
// It returns ErrPermission when the program may not open raw sockets.
func Open(deliver func(Reply)) (Transport, error) {
	s, err := openSender()
	if err != nil {
		return nil, err
	}
	t := &linuxTransport{sender: s, deliver: deliver, listening: make(map[socketKey]bool)}
	s.listen = t.listen
	t.read(s.family4.conn, DecodeTCP)
	if s.family6.conn != nil {
		t.read(s.family6.conn, DecodeTCP)
	}
	// The ICMP sockets are an extra: without one, an unreachable report is
	// not seen and its port is found filtered by its silence instead.
	t.readOnly(networkICMP4, DecodeICMPv4)
	t.readOnly(networkICMP6, DecodeICMPv6)
	return t, nil
}

// PermissionHelp says what a packet scan needs on this system.
func PermissionHelp() string {
	return "run RaadMap as root, or give the program the capability CAP_NET_RAW " +
		"(for example: sudo setcap cap_net_raw+ep /path/to/raadmap)"
}

// decoder reads what a raw socket returned as a reply.
type decoder func(src netip.Addr, data []byte, at time.Time) (Reply, error)

// readOnly opens a raw socket that is only read, and reads it.
func (t *linuxTransport) readOnly(network string, decode decoder) {
	conn, err := net.ListenIP(network, nil)
	if err != nil {
		return
	}
	_ = conn.SetReadBuffer(readBufferBytes)
	t.readSockets = append(t.readSockets, conn)
	t.read(conn, decode)
}

// read starts the goroutine that reads one socket until it is closed. It
// may be called while the transport is in use, for a socket the sender
// opened on the way. The
// net package returns what an IPv4 raw socket read without its IP header,
// and an IPv6 raw socket never has one, so both families arrive as the
// bare segment or message and the address it came from.
func (t *linuxTransport) read(conn *net.IPConn, decode decoder) {
	t.readers.Go(func() {
		buf := make([]byte, maxPacketBytes)
		for {
			n, from, err := conn.ReadFromIP(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(errorPause)
				continue
			}
			src, ok := netip.AddrFromSlice(from.IP)
			if !ok {
				continue
			}
			if reply, err := decode(src, buf[:n], time.Now()); err == nil {
				t.deliver(reply)
			}
		}
	})
}

// listen opens, the first time a packet of UDP or SCTP is sent in a family,
// the raw socket of that protocol and family that its answers arrive on,
// and reads it. The answers of the other protocols arrive on the sockets
// Open reads from the start: TCP and the two ICMPs.
func (t *linuxTransport) listen(v6 bool, proto uint8) {
	var decode decoder
	switch proto {
	case ProtoUDP:
		decode = DecodeUDP
	case ProtoSCTP:
		decode = DecodeSCTP
	default:
		return
	}
	key := socketKey{v6: v6, proto: proto}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.listening[key] {
		return
	}
	t.listening[key] = true
	network := "ip4:"
	if v6 {
		network = "ip6:"
	}
	conn, err := net.ListenIP(network+strconv.Itoa(int(proto)), nil)
	if err != nil {
		// Without it an answer in the probe's own protocol is not seen,
		// and the probe is judged by its ICMP reports and its silence.
		return
	}
	_ = conn.SetReadBuffer(readBufferBytes)
	t.readSockets = append(t.readSockets, conn)
	t.read(conn, decode)
}

// Local returns the address and port segments to dst leave from.
func (t *linuxTransport) Local(dst netip.Addr) (netip.AddrPort, error) {
	return t.local(dst)
}

// SendTCP sends one TCP segment to dst.
func (t *linuxTransport) SendTCP(dst netip.Addr, segment []byte) error {
	return t.sendTCP(dst, segment)
}

// SendIP sends one packet of any protocol to dst.
func (t *linuxTransport) SendIP(dst netip.Addr, proto, hops uint8, payload []byte) error {
	return t.sendIP(dst, proto, hops, payload)
}

// Close stops the readers and releases the sockets.
func (t *linuxTransport) Close() error {
	t.closing.Do(func() {
		t.sender.close()
		t.mu.Lock()
		for _, conn := range t.readSockets {
			_ = conn.Close()
		}
		t.mu.Unlock()
		t.readers.Wait()
	})
	return nil
}
