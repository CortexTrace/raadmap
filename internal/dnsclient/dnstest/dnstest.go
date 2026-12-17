// Package dnstest runs a small DNS server on this machine's loopback
// address for the tests of the packages that can be pointed at a DNS server
// (--dns-servers). It answers from a table the test gives it and counts
// the questions it was asked. It listens on a loopback address only.
package dnstest

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
)

// Zone is what a Server answers from.
type Zone struct {
	// Addresses gives the addresses of a name, written in full with its
	// final dot ("web.lab.test.").
	Addresses map[string][]netip.Addr
	// Aliases gives the name a name is an alias of.
	Aliases map[string]string
	// Pointers gives the names a reverse name resolves to
	// ("1.0.0.127.in-addr.arpa.").
	Pointers map[string][]string
	// TruncateDatagrams makes every answer sent by datagram empty and
	// marked as truncated, so that a client must ask again over TCP.
	TruncateDatagrams bool
	// Fail makes every answer a server failure.
	Fail bool
}

// Server is a DNS server on a loopback address.
type Server struct {
	zone     Zone
	datagram net.PacketConn
	stream   net.Listener
	wg       sync.WaitGroup

	mu sync.Mutex
	// asked holds every question received, as "name TYPE" ("web.lab.test.
	// TypeA"), and overStream counts those that came over TCP.
	asked      []string
	overStream int
}

// loopback is the address a Server listens on, with a port the system
// picks.
const loopback = "127.0.0.1:0"

// readBuffer is the size of the buffer a question is read into.
const readBuffer = 1500

// timeToLive is the lifetime the records of an answer state, in seconds.
const timeToLive = 60

// Start runs a server for zone on a loopback address, on one port the
// system picks, for datagrams and TCP alike. Close stops it.
func Start(zone Zone) (*Server, error) {
	return StartAt(zone, loopback)
}

// StartAt is Start on an address and port of the caller's choosing, for a
// test that may listen on the port of the DNS itself.
func StartAt(zone Zone, address string) (*Server, error) {
	datagram, err := net.ListenPacket("udp", address)
	if err != nil {
		return nil, err
	}
	stream, err := net.Listen("tcp", datagram.LocalAddr().String())
	if err != nil {
		_ = datagram.Close()
		return nil, err
	}
	s := &Server{zone: zone, datagram: datagram, stream: stream}
	s.wg.Go(s.serveDatagrams)
	s.wg.Go(s.serveStreams)
	return s, nil
}

// Addr returns the address and port the server listens on.
func (s *Server) Addr() netip.AddrPort {
	return netip.MustParseAddrPort(s.datagram.LocalAddr().String())
}

// Close stops the server and waits for it.
func (s *Server) Close() {
	_ = s.datagram.Close()
	_ = s.stream.Close()
	s.wg.Wait()
}

// Asked returns every question received so far, each as its name and type.
func (s *Server) Asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

// OverStream returns how many questions came over TCP.
func (s *Server) OverStream() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.overStream
}

// serveDatagrams answers the questions that arrive by datagram.
func (s *Server) serveDatagrams() {
	buf := make([]byte, readBuffer)
	for {
		n, from, err := s.datagram.ReadFrom(buf)
		if err != nil {
			return
		}
		if reply := s.answer(buf[:n], false); reply != nil {
			_, _ = s.datagram.WriteTo(reply, from)
		}
	}
}

// serveStreams answers the questions that arrive over TCP, one a
// connection.
func (s *Server) serveStreams() {
	for {
		conn, err := s.stream.Accept()
		if err != nil {
			return
		}
		s.wg.Go(func() {
			defer conn.Close()
			query, err := readFramed(conn)
			if err != nil {
				return
			}
			if reply := s.answer(query, true); reply != nil {
				framed := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
				_, _ = conn.Write(append(framed, reply...))
			}
		})
	}
}

// readFramed reads one message with its length before it.
func readFramed(conn net.Conn) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	_, err := io.ReadFull(conn, message)
	return message, err
}

// answer builds the reply to one query, or nil for a query that cannot be
// read.
func (s *Server) answer(query []byte, overStream bool) []byte {
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil || len(message.Questions) != 1 {
		return nil
	}
	question := message.Questions[0]
	s.mu.Lock()
	s.asked = append(s.asked, question.Name.String()+" "+question.Type.String())
	if overStream {
		s.overStream++
	}
	s.mu.Unlock()
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: message.ID, Response: true, RecursionAvailable: true},
		Questions: message.Questions,
	}
	switch {
	case s.zone.Fail:
		reply.RCode = dnsmessage.RCodeServerFailure
	case s.zone.TruncateDatagrams && !overStream:
		reply.Truncated = true
	default:
		var err error
		if reply.Answers, err = s.records(question); errors.Is(err, errNoName) {
			reply.RCode = dnsmessage.RCodeNameError
		}
	}
	packed, err := reply.Pack()
	if err != nil {
		return nil
	}
	return packed
}

// errNoName is returned for a name the zone does not hold at all.
var errNoName = errors.New("no such name")

// records returns the zone's records for a question, the aliases on the
// way to them first.
func (s *Server) records(question dnsmessage.Question) ([]dnsmessage.Resource, error) {
	var out []dnsmessage.Resource
	owner := question.Name
	known := false
	for {
		target, aliased := s.zone.Aliases[strings.ToLower(owner.String())]
		if !aliased {
			break
		}
		known = true
		next := dnsmessage.MustNewName(target)
		out = append(out, dnsmessage.Resource{Header: header(owner, dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: next}})
		owner = next
	}
	key := strings.ToLower(owner.String())
	addrs, hasAddrs := s.zone.Addresses[key]
	names, hasNames := s.zone.Pointers[key]
	if !known && !hasAddrs && !hasNames {
		return nil, errNoName
	}
	for _, addr := range addrs {
		switch {
		case question.Type == dnsmessage.TypeA && addr.Is4():
			out = append(out, dnsmessage.Resource{Header: header(owner, dnsmessage.TypeA), Body: &dnsmessage.AResource{A: addr.As4()}})
		case question.Type == dnsmessage.TypeAAAA && addr.Is6():
			out = append(out, dnsmessage.Resource{Header: header(owner, dnsmessage.TypeAAAA), Body: &dnsmessage.AAAAResource{AAAA: addr.As16()}})
		}
	}
	if question.Type == dnsmessage.TypePTR {
		for _, name := range names {
			out = append(out, dnsmessage.Resource{Header: header(owner, dnsmessage.TypePTR), Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(name)}})
		}
	}
	return out, nil
}

// header is the header of one record of an answer.
func header(name dnsmessage.Name, kind dnsmessage.Type) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: name, Type: kind, Class: dnsmessage.ClassINET, TTL: timeToLive}
}
