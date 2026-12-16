package names

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Every test in this package talks to this machine only. The stand-ins
// below listen on the loopback address, on ports the system picks.

// loopback is the address every stand-in device listens on.
var loopback = netip.MustParseAddr("127.0.0.1")

// Waits for the tests' resolvers.
const (
	// testWait is how long a stand-in is given to answer. The stand-ins
	// answer at once and the lookup returns as soon as they have, so this
	// is generous on purpose: a slow machine must not fail a test.
	testWait = 3 * time.Second
	// shortWait is for a test that expects no usable answer and so waits
	// the whole time out.
	shortWait = 150 * time.Millisecond
)

// standIn is a stand-in device for one protocol: a UDP listener on
// loopback that answers each datagram as its reply function says.
type standIn struct {
	// port is the port the stand-in listens on.
	port uint16
	mu   sync.Mutex
	// requests holds every datagram received.
	requests [][]byte
}

// received returns the datagrams the stand-in has been sent.
func (s *standIn) received() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.requests...)
}

// respond starts a stand-in that answers each datagram with the datagrams
// reply returns, from the port it listens on.
func respond(t *testing.T, reply func(request []byte) [][]byte) *standIn {
	t.Helper()
	return startStandIn(t, reply, false)
}

// respondFromAnotherPort starts a stand-in that sends its answers from a
// second socket, as some UPnP devices do.
func respondFromAnotherPort(t *testing.T, reply func(request []byte) [][]byte) *standIn {
	t.Helper()
	return startStandIn(t, reply, true)
}

// startStandIn starts a stand-in device.
func startStandIn(t *testing.T, reply func(request []byte) [][]byte, otherPort bool) *standIn {
	t.Helper()
	listener := listenLoopback(t)
	sender := listener
	if otherPort {
		sender = listenLoopback(t)
	}
	s := &standIn{port: listener.LocalAddr().(*net.UDPAddr).AddrPort().Port()}
	go func() {
		buffer := make([]byte, maxDatagram)
		for {
			n, from, err := listener.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			request := append([]byte(nil), buffer[:n]...)
			s.mu.Lock()
			s.requests = append(s.requests, request)
			s.mu.Unlock()
			for _, answer := range reply(request) {
				sender.WriteToUDPAddrPort(answer, from)
			}
		}
	}()
	return s
}

// listenLoopback opens a UDP socket on loopback that closes with the test.
func listenLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// silent starts a stand-in that receives and never answers.
func silent(t *testing.T) *standIn {
	t.Helper()
	return respond(t, func([]byte) [][]byte { return nil })
}

// withID returns answer with its first two bytes replaced by the first
// two of request: the identifier a DNS or NetBIOS answer must repeat.
func withID(answer, request []byte) []byte {
	out := append([]byte(nil), answer...)
	copy(out, request[:2])
	return out
}

// join concatenates the parts of a hand-written message.
func join(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

// fakeDNS is a reverse resolver that answers from a table.
type fakeDNS struct {
	// names maps an address to the names it resolves back to.
	names map[string][]string
	mu    sync.Mutex
	// asked lists the addresses looked up.
	asked []string
}

// LookupAddr implements ReverseResolver.
func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.mu.Lock()
	f.asked = append(f.asked, addr)
	f.mu.Unlock()
	if names, ok := f.names[addr]; ok {
		return names, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}

// recorder stands in for the network: it records each question put and
// answers none.
type recorder struct {
	mu        sync.Mutex
	questions []question
}

// send implements Resolver.send.
func (r *recorder) send(_ context.Context, q question, _ func([]byte) bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.questions = append(r.questions, q)
	return nil
}

// count returns how many questions were put.
func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.questions)
}
