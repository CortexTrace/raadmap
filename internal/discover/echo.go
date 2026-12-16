package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/cortextrace/raadmap/internal/realnet"
)

// This file sends echo requests (RFC 792 for IPv4, RFC 4443 for IPv6) the
// way an unprivileged program may: through a datagram socket for the ICMP
// protocol, which the kernel fills in and checks. macOS always allows it;
// Linux allows it for the groups its administrator names (see
// echo_linux.go). No packet is built by hand and no raw socket is opened.

// Values of the echo requests sent.
const (
	// echoIPv4Network and echoIPv6Network name the unprivileged sockets.
	echoIPv4Network = "udp4"
	echoIPv6Network = "udp6"
	// The numbers the two protocols carry in an IP header (IANA protocol
	// numbers), which tell the parser how to read a message.
	protocolICMP   = 1
	protocolICMPv6 = 58
	// echoIDMask keeps the identifier within its 16 bits.
	echoIDMask = 0xffff
	// echoBuffer is room for any reply: the largest Ethernet frame.
	echoBuffer = 1500
	// echoGatherRoom is how many replies to one multicast request are
	// taken, however many arrive. Whoever answers a request to a group
	// chooses the address it answers from, so one device can send as many
	// answers as it likes; this is the most a request ever returns.
	echoGatherRoom = 4096
)

// echoPayload is the data of every request. It names the sender, as a
// request that has nothing to hide may.
var echoPayload = []byte("RaadMap")

// errEchoClosed is returned once the sockets have been closed.
var errEchoClosed = errors.New("the echo sockets are closed")

// Family is an address family echo requests are sent in. The two have
// separate sockets, which a system allows or refuses separately.
type Family int

// The address families.
const (
	// IPv4 is the family of addresses such as 192.0.2.1.
	IPv4 Family = iota
	// IPv6 is the family of addresses such as 2001:db8::1.
	IPv6
)

// String names the family for a message.
func (f Family) String() string {
	if f == IPv6 {
		return "IPv6"
	}
	return "IPv4"
}

// FamilyOf returns the family of an address.
func FamilyOf(addr netip.Addr) Family {
	if addr.Is6() {
		return IPv6
	}
	return IPv4
}

// echoReply is one answer to an echo request.
type echoReply struct {
	// from is the device that answered.
	from netip.Addr
	// iface names the interface the answer arrived on, as the socket said
	// with the answer itself; "" when the system did not say (see
	// arrivalReceiver).
	iface string
	// arrived is when the answer was read.
	arrived time.Time
	// latency is the time from the request to the answer.
	latency time.Duration
}

// pinger sends echo requests. The system's is an echoer; tests supply
// their own.
type pinger interface {
	// available returns nil when echo requests can be sent to addresses of
	// the given family, and otherwise the reason they cannot.
	available(family Family) error
	// usable reports whether a request can be sent to addr's family.
	usable(addr netip.Addr) bool
	// ping sends one request to addr and waits up to wait for its answer.
	ping(ctx context.Context, addr netip.Addr, wait time.Duration) (latency time.Duration, answered bool)
	// gather sends one request to a multicast group and returns every
	// answer that arrives within wait.
	gather(ctx context.Context, group netip.Addr, wait time.Duration) []echoReply
	// close releases the sockets.
	close() error
}

// echoKey names a request awaiting its answer: who was asked, and the
// sequence number of the request.
type echoKey struct {
	addr netip.Addr
	seq  int
}

// echoSocket is the socket of one address family, or the reason it could
// not be opened.
type echoSocket struct {
	conn *icmp.PacketConn
	err  error
	// tried is set once opening has been attempted.
	tried bool
}

// echoer sends echo requests through the system's unprivileged sockets,
// one for each address family, opened when first needed.
type echoer struct {
	// id is the identifier every request carries.
	id int

	mu sync.Mutex
	// v4 and v6 are the sockets.
	v4, v6 echoSocket
	closed bool
	// seq is the sequence number of the last request.
	seq int
	// waiting holds the requests that await one answer, and gathering
	// those that collect every answer.
	waiting   map[echoKey]chan time.Time
	gathering map[int]chan echoReply
}

// newEchoer returns an echoer with no socket open yet.
func newEchoer() *echoer {
	return &echoer{
		id:        os.Getpid() & echoIDMask,
		waiting:   make(map[echoKey]chan time.Time),
		gathering: make(map[int]chan echoReply),
	}
}

// socket returns the open socket for an address family, opening it on
// first use, or the reason it cannot be opened.
func (p *echoer) socket(ipv6Family bool) (*icmp.PacketConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errEchoClosed
	}
	s, network, address := &p.v4, echoIPv4Network, "0.0.0.0"
	if ipv6Family {
		s, network, address = &p.v6, echoIPv6Network, "::"
	}
	if !s.tried {
		s.tried = true
		if s.conn, s.err = icmp.ListenPacket(network, address); s.err == nil {
			go p.read(s.conn, ipv6Family)
		}
	}
	return s.conn, s.err
}

// available implements pinger. Each family has a socket of its own, and a
// system may allow one and refuse the other (one with IPv6 switched off,
// say), so the answer for one family says nothing of the other.
func (p *echoer) available(family Family) error {
	if _, err := p.socket(family == IPv6); err != nil {
		return explainEcho(err)
	}
	return nil
}

// usable implements pinger.
func (p *echoer) usable(addr netip.Addr) bool {
	_, err := p.socket(addr.Is6())
	return err == nil
}

// request builds one echo request and returns its bytes and its sequence
// number.
func (p *echoer) request(ipv6Family bool) ([]byte, int, error) {
	p.mu.Lock()
	p.seq = (p.seq + 1) & echoIDMask
	seq := p.seq
	p.mu.Unlock()
	message := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: p.id, Seq: seq, Data: echoPayload}}
	if ipv6Family {
		message.Type = ipv6.ICMPTypeEchoRequest
	}
	bytes, err := message.Marshal(nil)
	return bytes, seq, err
}

// send writes a request to addr: a device, or a group of them. Every echo
// request leaves through here.
//
// This is the real network. A test may come here for a loopback address
// only (see internal/realnet); a test of another address gives the engine a
// scripted pinger.
func send(conn *icmp.PacketConn, request []byte, addr netip.Addr) error {
	realnet.MayReach("discover: an echo request", addr)
	_, err := conn.WriteTo(request, &net.UDPAddr{IP: addr.AsSlice(), Zone: addr.Zone()})
	return err
}

// ping implements pinger.
func (p *echoer) ping(ctx context.Context, addr netip.Addr, wait time.Duration) (time.Duration, bool) {
	conn, err := p.socket(addr.Is6())
	if err != nil {
		return 0, false
	}
	request, seq, err := p.request(addr.Is6())
	if err != nil {
		return 0, false
	}
	key := echoKey{addr: addr, seq: seq}
	answer := make(chan time.Time, 1)
	p.mu.Lock()
	p.waiting[key] = answer
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiting, key)
		p.mu.Unlock()
	}()
	sent := time.Now()
	if send(conn, request, addr) != nil {
		return 0, false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case at := <-answer:
		return at.Sub(sent), true
	case <-timer.C:
	case <-ctx.Done():
	}
	return 0, false
}

// gather implements pinger.
func (p *echoer) gather(ctx context.Context, group netip.Addr, wait time.Duration) []echoReply {
	conn, err := p.socket(group.Is6())
	if err != nil {
		return nil
	}
	request, seq, err := p.request(group.Is6())
	if err != nil {
		return nil
	}
	answers := make(chan echoReply, echoGatherRoom)
	p.mu.Lock()
	p.gathering[seq] = answers
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.gathering, seq)
		p.mu.Unlock()
	}()
	sent := time.Now()
	if send(conn, request, group) != nil {
		return nil
	}
	return collectReplies(ctx, answers, sent, wait)
}

// collectReplies takes the answers to a multicast request as they arrive,
// for as long as wait, and returns them with the time each took. It stops
// early at echoGatherRoom answers: what arrives after that is not taken.
func collectReplies(ctx context.Context, answers <-chan echoReply, sent time.Time, wait time.Duration) []echoReply {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var replies []echoReply
	for len(replies) < echoGatherRoom {
		select {
		case reply := <-answers:
			reply.latency = reply.arrived.Sub(sent)
			replies = append(replies, reply)
		case <-timer.C:
			return replies
		case <-ctx.Done():
			return replies
		}
	}
	return replies
}

// receiveFunc reads the next message of an echo socket into buffer. It
// returns the length of the message, its sender and the name of the
// interface it arrived on, or "" where the system does not say.
type receiveFunc func(buffer []byte) (n int, peer net.Addr, iface string, err error)

// plainReceiver reads a socket without asking where each message arrived.
// It serves IPv4, whose answers nobody needs the interface of: the only
// request sent to a group is the IPv6 one.
func plainReceiver(conn *icmp.PacketConn) receiveFunc {
	return func(buffer []byte) (int, net.Addr, string, error) {
		n, peer, err := conn.ReadFrom(buffer)
		return n, peer, "", err
	}
}

// arrivalReceiver reads an IPv6 echo socket and says, for every message,
// which interface it arrived on. The socket is asked to hand that over
// beside each message, as a control message (RFC 3542 section 6.2, the
// option IPV6_RECVPKTINFO, set through golang.org/x/net/ipv6). Any program
// may ask it of its own socket; no privileges are needed.
//
// The sender's address alone does not say as much: only a link-local
// address carries its interface as a zone, so without this an answer from
// any other kind of address could not be told from one that came in on
// another link. Where a system refuses the option the reading goes on
// without it and reports no interface, and fromLink then has the zone
// alone to go by.
func arrivalReceiver(conn *icmp.PacketConn) receiveFunc {
	packets := conn.IPv6PacketConn()
	if packets == nil || packets.SetControlMessage(ipv6.FlagInterface, true) != nil {
		return plainReceiver(conn)
	}
	// One reader goroutine calls the function, so the names it has looked
	// up need no lock.
	names := make(map[int]string)
	return func(buffer []byte) (int, net.Addr, string, error) {
		n, control, peer, err := packets.ReadFrom(buffer)
		if err != nil || control == nil || control.IfIndex <= 0 {
			return n, peer, "", err
		}
		name, known := names[control.IfIndex]
		if !known {
			name = interfaceName(control.IfIndex)
			names[control.IfIndex] = name
		}
		return n, peer, name, nil
	}
}

// interfaceName turns an interface index into its name, or "" when the
// interface has gone.
func interfaceName(index int) string {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return ""
	}
	return iface.Name
}

// read hands every echo reply that arrives on a socket to the request it
// answers, until the socket is closed.
func (p *echoer) read(conn *icmp.PacketConn, ipv6Family bool) {
	protocol, replyType := protocolICMP, icmp.Type(ipv4.ICMPTypeEchoReply)
	receive := plainReceiver(conn)
	if ipv6Family {
		protocol, replyType = protocolICMPv6, ipv6.ICMPTypeEchoReply
		receive = arrivalReceiver(conn)
	}
	buffer := make([]byte, echoBuffer)
	for {
		n, peer, iface, err := receive(buffer)
		if err != nil {
			return
		}
		arrived := time.Now()
		message, err := icmp.ParseMessage(protocol, buffer[:n])
		if err != nil || message.Type != replyType {
			continue
		}
		echo, isEcho := message.Body.(*icmp.Echo)
		from, known := peerAddr(peer)
		if !isEcho || !known || (echoIDChecked && echo.ID != p.id) {
			continue
		}
		p.deliver(echoKey{addr: from, seq: echo.Seq}, arrived, iface)
	}
}

// deliver gives one reply to the request waiting for it: the request sent
// to that device or, failing that, the multicast request of that sequence
// number. iface names the interface the reply arrived on, when the socket
// said.
func (p *echoer) deliver(key echoKey, arrived time.Time, iface string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if answer, waiting := p.waiting[key]; waiting {
		select {
		case answer <- arrived:
		default:
		}
		return
	}
	if answers, gathering := p.gathering[key.seq]; gathering {
		select {
		case answers <- echoReply{from: key.addr, iface: iface, arrived: arrived}:
		default:
		}
	}
}

// peerAddr reads the sender of a reply.
func peerAddr(peer net.Addr) (netip.Addr, bool) {
	udp, isUDP := peer.(*net.UDPAddr)
	if !isUDP {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(udp.IP)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(udp.Zone), true
}

// close implements pinger.
func (p *echoer) close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	var errs []error
	for _, s := range []*echoSocket{&p.v4, &p.v6} {
		if s.conn != nil {
			errs = append(errs, s.conn.Close())
			s.conn = nil
		}
	}
	return errors.Join(errs...)
}
