package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

// TestPPTPStartRequestLayout checks the Start-Control-Connection-Request
// against RFC 2637 s2.1: 156 bytes, the control message header with the
// magic cookie, version 1.0, and RaadMap's name in the two text fields.
func TestPPTPStartRequestLayout(t *testing.T) {
	msg := pptpStartRequestMessage()
	if len(msg) != pptpRequestBytes || binary.BigEndian.Uint16(msg[0:2]) != pptpRequestBytes {
		t.Fatalf("length %d, length field %d, want %d", len(msg), binary.BigEndian.Uint16(msg[0:2]), pptpRequestBytes)
	}
	want := []byte{0, 1, 0x1A, 0x2B, 0x3C, 0x4D, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}
	if !bytes.Equal(msg[2:28], want) {
		t.Errorf("header and fixed fields % x, want % x", msg[2:28], want)
	}
	if host := string(bytes.TrimRight(msg[28:92], "\x00")); host != pptpHostName {
		t.Errorf("host name %q", host)
	}
	if vendor := string(bytes.TrimRight(msg[92:156], "\x00")); vendor != pptpVendorName {
		t.Errorf("vendor %q", vendor)
	}
	stop := pptpStopRequestMessage()
	if len(stop) != pptpStopBytes || binary.BigEndian.Uint16(stop[8:10]) != pptpStopRequest || stop[12] != pptpStopGeneral {
		t.Errorf("stop request % x", stop)
	}
}

// TestS7RequestLayout checks every request of the S7 probe byte for byte:
// the ISO transport connection request (RFC 1006 s6, ITU-T X.224 s13.3),
// the set-up communication job and the read of a system status list.
func TestS7RequestLayout(t *testing.T) {
	cases := []struct {
		name string
		got  []byte
		want []byte
	}{
		{"connection request", cotpConnectionRequest(), []byte{
			0x03, 0x00, 0x00, 0x16, 0x11, 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00,
			0xC0, 0x01, 0x0A, 0xC1, 0x02, 0x01, 0x00, 0xC2, 0x02, 0x01, 0x02}},
		{"set-up", s7Message(s7Job, 1, s7SetupParameter(), nil), []byte{
			0x03, 0x00, 0x00, 0x19, 0x02, 0xF0, 0x80,
			0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00,
			0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0}},
		{"read SZL", s7Message(s7UserData, 2, s7ReadSZLParameter(), s7ReadSZLData(szlComponentIdent)), []byte{
			0x03, 0x00, 0x00, 0x21, 0x02, 0xF0, 0x80,
			0x32, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00, 0x08, 0x00, 0x08,
			0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00,
			0xFF, 0x09, 0x00, 0x04, 0x00, 0x1C, 0x00, 0x00}},
	}
	for _, c := range cases {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s:\n got % x\nwant % x", c.name, c.got, c.want)
		}
	}
}

// TestENIPListIdentityLayout checks the ListIdentity request: a 24-byte
// encapsulation header with command 0x63, no length, no session and a
// zero status.
func TestENIPListIdentityLayout(t *testing.T) {
	msg := enipListIdentityMessage()
	if len(msg) != enipHeaderBytes || binary.LittleEndian.Uint16(msg[0:2]) != enipListIdentity {
		t.Fatalf("request % x", msg)
	}
	if !bytes.Equal(msg[2:12], make([]byte, 10)) || !bytes.Equal(msg[20:24], make([]byte, 4)) {
		t.Errorf("length, session, status or options not zero: % x", msg)
	}
}

// scriptedServer answers the requests of one connection in turn with the
// replies it was given and keeps every request, so a test can count what a
// probe sent. When the replies run out it reads one more request, then
// closes.
type scriptedServer struct {
	mu       sync.Mutex
	requests [][]byte
}

// listenScripted starts a scriptedServer on loopback and returns it with
// its address.
func listenScripted(t *testing.T, replies ...[]byte) (*scriptedServer, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ss := &scriptedServer{}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		for i := 0; i <= len(replies); i++ {
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			n, err := c.Read(buf)
			if n > 0 {
				ss.mu.Lock()
				ss.requests = append(ss.requests, append([]byte(nil), buf[:n]...))
				ss.mu.Unlock()
			}
			if err != nil || i == len(replies) {
				return
			}
			if _, err := c.Write(replies[i]); err != nil {
				return
			}
		}
	}()
	return ss, ln.Addr().String()
}

// sent returns how many requests the server received.
func (ss *scriptedServer) sent() int {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return len(ss.requests)
}

// runScripted runs one probe against a scripted server and returns how many
// requests the probe sent.
func runScripted(t *testing.T, p Probe, replies ...[]byte) int {
	t.Helper()
	ss, address := listenScripted(t, replies...)
	r := NewRunner(Config{Timeout: 500 * time.Millisecond, IdleGap: 50 * time.Millisecond})
	if _, err := r.Run(context.Background(), Target{Address: address}, p); err != nil {
		t.Fatal(err)
	}
	// The server records the last request after the probe has closed.
	time.Sleep(100 * time.Millisecond)
	return ss.sent()
}

// S7 replies for the scripted server.
var (
	s7Refusal      = []byte{0x03, 0x00, 0x00, 0x0B, 0x06, 0x80, 0x00, 0x01, 0x00, 0x01, 0x88}
	s7Confirm      = []byte{0x03, 0x00, 0x00, 0x0B, 0x06, 0xD0, 0x00, 0x01, 0x00, 0x01, 0x00}
	s7SetupOK      = []byte{0x03, 0x00, 0x00, 0x1B, 0x02, 0xF0, 0x80, 0x32, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0xF0}
	s7SetupRefused = []byte{0x03, 0x00, 0x00, 0x13, 0x02, 0xF0, 0x80, 0x32, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x81, 0x04}
	s7ReadRefused  = []byte{0x03, 0x00, 0x00, 0x21, 0x02, 0xF0, 0x80, 0x32, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00, 0x0C, 0x00, 0x04, 0x00, 0x01, 0x12, 0x08, 0x12, 0x84, 0x01, 0x00, 0x00, 0x00, 0xD4, 0x01, 0x0A, 0x00, 0x00, 0x00}
	s7ReadOK       = []byte{0x03, 0x00, 0x00, 0x29, 0x02, 0xF0, 0x80, 0x32, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x12, 0x08, 0x12, 0x84, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x09, 0x00, 0x08, 0x00, 0x1C, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00}
)

// TestS7StopsAtFirstRefusal checks that the S7 probe sends its next request
// only when the device accepted the previous one: a refused connection
// draws nothing more, a refused set-up no read, and a refused read no
// second read.
func TestS7StopsAtFirstRefusal(t *testing.T) {
	cases := []struct {
		name    string
		replies [][]byte
		want    int
	}{
		{"connection refused", [][]byte{s7Refusal}, 1},
		{"set-up refused", [][]byte{s7Confirm, s7SetupRefused}, 2},
		{"first read refused", [][]byte{s7Confirm, s7SetupOK, s7ReadRefused}, 3},
		{"every step accepted", [][]byte{s7Confirm, s7SetupOK, s7ReadOK, s7ReadOK}, 4},
	}
	for _, c := range cases {
		if got := runScripted(t, s7Identify, c.replies...); got != c.want {
			t.Errorf("%s: %d requests sent, want %d", c.name, got, c.want)
		}
	}
}

// TestPPTPClosesOnlyAnAcceptedConnection checks that the stop request
// follows only a reply that accepted the control connection.
func TestPPTPClosesOnlyAnAcceptedConnection(t *testing.T) {
	reply := func(result byte) []byte {
		b := make([]byte, pptpRequestBytes)
		copy(b, []byte{0, 0x9C, 0, 1, 0x1A, 0x2B, 0x3C, 0x4D, 0, 2, 0, 0, 1, 0, result})
		return b
	}
	if got := runScripted(t, pptpStart, reply(pptpSuccess)); got != 2 {
		t.Errorf("accepted: %d requests sent, want the start and the stop", got)
	}
	if got := runScripted(t, pptpStart, reply(4)); got != 1 {
		t.Errorf("refused: %d requests sent, want the start only", got)
	}
}
