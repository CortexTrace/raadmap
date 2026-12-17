//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package packet

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// replyWait is how long a test waits for a reply on the loopback interface.
const replyWait = 2 * time.Second

// stoppedBy runs call and returns the message it was stopped with, or ""
// when it returned.
func stoppedBy(call func()) (message string) {
	defer func() {
		if stopped := recover(); stopped != nil {
			message, _ = stopped.(string)
		}
	}()
	call()
	return ""
}

// TestEveryWayOutOfTheTransportIsGuarded checks that the sender asks the
// guard of the real network before it looks up a route or sends, for an
// address that is not this machine's. Nothing here sends: each call is
// stopped first, which is what the test proves.
func TestEveryWayOutOfTheTransportIsGuarded(t *testing.T) {
	s := &sender{}
	for _, text := range []string{"192.0.2.7", "192.168.1.5", "2001:db8::5", "::ffff:192.0.2.7"} {
		dst := netip.MustParseAddr(text)
		if message := stoppedBy(func() { _, _ = s.local(dst) }); !strings.Contains(message, "packet: a TCP segment") {
			t.Errorf("the route to %s was looked up past the guard (it said %q)", dst, message)
		}
		if message := stoppedBy(func() { _ = s.sendTCP(dst, nil) }); !strings.Contains(message, "packet: a TCP segment") {
			t.Errorf("a segment to %s was not stopped by the guard (it said %q)", dst, message)
		}
	}
}

// TestOpenWithoutTheRightSaysSo runs where the tests have no right to open
// raw sockets, which is the ordinary case on a developer's machine: Open
// must say so with ErrPermission, and the help must say what to do.
func TestOpenWithoutTheRightSaysSo(t *testing.T) {
	transport, err := Open(func(Reply) {})
	if err == nil {
		transport.Close()
		t.Skip("this run may open raw sockets, so the refusal cannot be shown")
	}
	if !errors.Is(err, ErrPermission) {
		t.Fatalf("Open failed with %v, want ErrPermission", err)
	}
	if help := PermissionHelp(); !strings.Contains(help, "root") {
		t.Errorf("the help does not say what is needed: %q", help)
	}
}

// collected gathers the replies a transport delivers.
type collected struct {
	mu      sync.Mutex
	replies []Reply
}

// add is the transport's deliver function.
func (c *collected) add(r Reply) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.replies = append(c.replies, r)
}

// await returns the first reply on a flow that acknowledges ack, waiting
// up to replyWait for it.
func (c *collected) await(t *testing.T, flow Flow, ack uint32) Reply {
	t.Helper()
	for deadline := time.Now().Add(replyWait); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		c.mu.Lock()
		for _, r := range c.replies {
			if r.Flow == flow && r.TCP.Ack == ack {
				c.mu.Unlock()
				return r
			}
		}
		c.mu.Unlock()
	}
	t.Fatalf("no reply arrived on %+v", flow)
	return Reply{}
}

// TestTheTransportSendsASynAndReadsItsAnswer runs where the tests may open
// raw sockets (as root, or with CAP_NET_RAW on Linux). It sends a SYN of
// this package's own making to a listening port and to a closed port of
// this machine, for each address family the machine has, and reads the
// SYN-ACK and the reset the kernel answers with. That the answers arrive
// shows the segment, its checksum included, was one a real TCP accepts.
func TestTheTransportSendsASynAndReadsItsAnswer(t *testing.T) {
	var got collected
	transport, err := Open(got.add)
	if errors.Is(err, ErrPermission) {
		t.Skipf("this run may not open raw sockets: %s", PermissionHelp())
	}
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	for _, loopback := range []string{"127.0.0.1", "::1"} {
		listener, err := net.Listen("tcp", net.JoinHostPort(loopback, "0"))
		if err != nil {
			t.Logf("%s: no listener (%v), so this family is left out", loopback, err)
			continue
		}
		defer listener.Close()
		idle, err := net.Listen("tcp", net.JoinHostPort(loopback, "0"))
		if err != nil {
			t.Fatal(err)
		}
		closed := uint16(idle.Addr().(*net.TCPAddr).Port)
		idle.Close()
		open := uint16(listener.Addr().(*net.TCPAddr).Port)

		dst := netip.MustParseAddr(loopback)
		local, err := transport.Local(dst)
		if err != nil {
			t.Fatalf("%s: %v", loopback, err)
		}
		const seq = 123456789
		for port, want := range map[uint16]TCPFlags{open: FlagSYN | FlagACK, closed: FlagRST | FlagACK} {
			syn := TCPHeader{SrcPort: local.Port(), DstPort: port, Seq: seq, Flags: FlagSYN, Window: 65535, MSS: 1460}
			if err := transport.SendTCP(dst, syn.Marshal(local.Addr(), dst)); err != nil {
				t.Fatalf("%s port %d: %v", loopback, port, err)
			}
			reply := got.await(t, NewFlow(ProtoTCP, dst, port, local.Port()), seq+1)
			if !reply.TCP.Flags.Has(want) {
				t.Errorf("%s port %d answered %s, want %s", loopback, port, reply.TCP.Flags, want)
			}
			if want.Has(FlagSYN) {
				// Tell the listener the connection will not be completed.
				reset := TCPHeader{SrcPort: local.Port(), DstPort: port, Seq: seq + 1, Flags: FlagRST}
				if err := transport.SendTCP(dst, reset.Marshal(local.Addr(), dst)); err != nil {
					t.Errorf("%s port %d: the reset was not sent: %v", loopback, port, err)
				}
			}
		}
	}
}

// TestClosingASenderThatNeverOpenedClosesNothing checks that a sender whose
// sockets were never opened, as when the first of them is refused, closes
// no descriptor of the program: standard input, whose number an unset field
// holds, must still be open afterwards.
func TestClosingASenderThatNeverOpenedClosesNothing(t *testing.T) {
	(&sender{}).close()
	if _, err := os.Stdin.Stat(); err != nil {
		t.Errorf("standard input was closed with the sender: %v", err)
	}
}

// awaitAny returns the first reply that want approves, waiting up to
// replyWait for it.
func (c *collected) awaitAny(t *testing.T, what string, want func(Reply) bool) Reply {
	t.Helper()
	for deadline := time.Now().Add(replyWait); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		c.mu.Lock()
		for _, r := range c.replies {
			if want(r) {
				c.mu.Unlock()
				return r
			}
		}
		c.mu.Unlock()
	}
	t.Fatalf("no answer arrived to %s", what)
	return Reply{}
}

// unusedPort returns a port of the IPv4 loopback address that nothing
// listens on, for TCP or for UDP as network says.
func unusedPort(t *testing.T, network string) uint16 {
	t.Helper()
	if network == "udp" {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

// TestTheTransportCarriesEveryProbeAndReadsItsAnswer runs where the tests
// may open raw sockets. To this machine's IPv4 loopback address it sends
// each kind of probe the packet scans make, and reads the answer this
// machine's own kernel gives: a reset to an ACK, "port unreachable" and a
// datagram to two UDP probes, an echo and a timestamp reply, "protocol
// unreachable" to a protocol nobody here speaks, and an ABORT or an ICMP
// report to an SCTP INIT. An answer shows that the packet, its checksum
// and its header included, was one a real kernel accepts.
func TestTheTransportCarriesEveryProbeAndReadsItsAnswer(t *testing.T) {
	var got collected
	transport, err := Open(got.add)
	if errors.Is(err, ErrPermission) {
		t.Skipf("this run may not open raw sockets: %s", PermissionHelp())
	}
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	dst := netip.MustParseAddr("127.0.0.1")
	local, err := transport.Local(dst)
	if err != nil {
		t.Fatal(err)
	}
	src, me := local.Addr(), local.Port()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	open := uint16(listener.Addr().(*net.TCPAddr).Port)
	const ack = 424242
	for _, port := range []uint16{open, unusedPort(t, "tcp")} {
		segment := TCPHeader{SrcPort: me, DstPort: port, Seq: 1, Ack: ack, Flags: FlagACK, Window: 1024}.Marshal(src, dst)
		if err := transport.SendTCP(dst, segment); err != nil {
			t.Fatal(err)
		}
		flow := NewFlow(ProtoTCP, dst, port, me)
		reset := got.awaitAny(t, "an ACK", func(r Reply) bool { return r.Flow == flow && r.TCP.Flags.Has(FlagRST) })
		if reset.TCP.Seq != ack {
			t.Errorf("port %d: the reset to an ACK has sequence number %d, want the ACK's own %d (RFC 9293)", port, reset.TCP.Seq, ack)
		}
	}

	closed := unusedPort(t, "udp")
	if err := transport.SendIP(dst, ProtoUDP, 0, UDPHeader{SrcPort: me, DstPort: closed}.Marshal(src, dst, nil)); err != nil {
		t.Fatal(err)
	}
	unreachable := got.awaitAny(t, "a datagram to a closed port", func(r Reply) bool {
		return r.Flow == NewFlow(ProtoUDP, dst, closed, me) && r.Kind == KindUnreachable
	})
	if unreachable.ICMPCode != CodePortUnreachable {
		t.Errorf("a closed UDP port drew code %d, want %d", unreachable.ICMPCode, CodePortUnreachable)
	}
	// The same with a time to live of one: a packet to this machine
	// crosses no router, so it arrives and is answered alike.
	once := unusedPort(t, "udp")
	if err := transport.SendIP(dst, ProtoUDP, 1, UDPHeader{SrcPort: me, DstPort: once}.Marshal(src, dst, nil)); err != nil {
		t.Fatal(err)
	}
	got.awaitAny(t, "a datagram with one hop", func(r Reply) bool { return r.Flow == NewFlow(ProtoUDP, dst, once, me) })

	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 64)
		n, from, err := echo.ReadFrom(buf)
		if err == nil {
			_, _ = echo.WriteTo(buf[:n], from)
		}
	}()
	listening := uint16(echo.LocalAddr().(*net.UDPAddr).Port)
	if err := transport.SendIP(dst, ProtoUDP, 0, UDPHeader{SrcPort: me, DstPort: listening}.Marshal(src, dst, []byte("hello"))); err != nil {
		t.Fatal(err)
	}
	got.awaitAny(t, "a datagram to a listening port", func(r Reply) bool {
		return r.Flow == NewFlow(ProtoUDP, dst, listening, me) && r.Kind == KindUDP
	})

	for request, answer := range map[uint8]uint8{ICMPv4Echo: ICMPv4EchoReply, ICMPv4Timestamp: ICMPv4TimestampReply} {
		if err := transport.SendIP(dst, ProtoICMP, 0, NewICMPQuery(request, me, uint16(request), time.Now()).Marshal()); err != nil {
			t.Fatal(err)
		}
		reply := got.awaitAny(t, QueryWord(request), func(r Reply) bool {
			return r.Flow == NewFlow(ProtoICMP, dst, 0, me) && r.Kind == KindICMPReply && r.ICMPSeq == uint16(request)
		})
		if reply.ICMPType != answer {
			t.Errorf("a %s drew type %d, want %d", QueryWord(request), reply.ICMPType, answer)
		}
	}

	const unspoken = 253 // set aside for experiments (RFC 3692)
	if err := transport.SendIP(dst, unspoken, 0, nil); err != nil {
		t.Fatal(err)
	}
	proto := got.awaitAny(t, "protocol 253", func(r Reply) bool { return r.Flow == NewFlow(unspoken, dst, 0, 0) })
	if proto.Kind != KindUnreachable || proto.ICMPCode != CodeProtocolUnreachable {
		t.Errorf("protocol 253 drew %+v, want protocol unreachable", proto)
	}

	const sctpPort = 9 // nothing listens there
	if err := transport.SendIP(dst, ProtoSCTP, 0, SCTPInit(me, sctpPort, 0x5ca1ab1e)); err != nil {
		t.Fatal(err)
	}
	answer := got.awaitAny(t, "an SCTP INIT", func(r Reply) bool { return r.Flow == NewFlow(ProtoSCTP, dst, sctpPort, me) })
	switch {
	case answer.Kind == KindSCTP && answer.SCTP.Chunk == SCTPChunkAbort:
		t.Logf("this kernel speaks SCTP and answered the INIT with an ABORT, tag %d, flags %#x", answer.SCTP.Tag, answer.SCTP.ChunkFlags)
	case answer.Kind == KindUnreachable:
		t.Logf("this kernel answered the INIT with ICMP code %d", answer.ICMPCode)
	default:
		t.Errorf("an SCTP INIT drew %+v", answer)
	}
}
