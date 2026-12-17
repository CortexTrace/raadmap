// Package dnsclient resolves names by asking DNS servers the operator named
// (--dns-servers), in place of the operating system's resolver.
//
// It is a stub resolver as RFC 1034 section 5.3.1 describes one: it asks a
// server that does the work of resolution (the query sets "recursion
// desired") and reads the answer. Each question goes out as one datagram
// (RFC 1035 section 4.2.1); an answer too long for a datagram, which the
// server marks as truncated, is asked again over TCP (RFC 1035 section
// 4.2.2, RFC 7766 section 5). The messages are built and read with
// golang.org/x/net/dns/dnsmessage.
//
// A name is asked exactly as it was given: no search list is tried and no
// file of the operating system (a hosts file, say) is read, because both
// belong to the system's resolver, which this package stands in for.
package dnsclient

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/realnet"
)

// Limits and defaults.
const (
	// Port is the port a DNS server listens on (RFC 1035 section 4.2).
	Port = 53
	// DefaultTimeout is how long one server is waited for when the caller's
	// context sets no nearer limit.
	DefaultTimeout = 2 * time.Second
	// maxDatagram is the longest answer a datagram may carry when the
	// question says nothing of a larger one (RFC 1035 section 4.2.1).
	maxDatagram = 512
	// maxAliases is how many aliases (CNAME records) are followed from the
	// name asked to the name that holds the addresses. RFC 1034 section
	// 3.6.2 asks that chains be short; a longer one is a mistake or a trap.
	maxAliases = 8
	// lengthPrefix is the size of the length that precedes a message sent
	// over TCP (RFC 1035 section 4.2.2).
	lengthPrefix = 2
)

// Networks a lookup may be kept to, as the standard library names them.
const (
	networkIPv4 = "ip4"
	networkIPv6 = "ip6"
)

// Client asks the servers it was given. The zero value has no server and
// answers every question with an error.
type Client struct {
	// Servers are asked in order: the next one only when the one before
	// gave no usable answer (silence, or a failure of its own). A server
	// that answers that the name does not exist has answered.
	Servers []netip.AddrPort
	// Timeout is how long one server is waited for; zero means
	// DefaultTimeout.
	Timeout time.Duration
}

// New returns a client for servers given by address, each asked on Port.
func New(servers []netip.Addr) *Client {
	c := &Client{}
	for _, server := range servers {
		c.Servers = append(c.Servers, netip.AddrPortFrom(server, Port))
	}
	return c
}

// ErrNoSuchName is wrapped by the error of a lookup the server answered
// with "no such name" or with no record of the kind asked for.
var ErrNoSuchName = errors.New("the DNS server knows no such name")

// LookupNetIP returns the addresses of host: IPv4 for network "ip4", IPv6
// for "ip6" and both for anything else. It satisfies targets.Resolver.
func (c *Client) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(fullyQualified(host))
	if err != nil {
		return nil, fmt.Errorf("%s cannot be asked of a DNS server: %w", output.EchoQuoted(host), err)
	}
	var addrs []netip.Addr
	var firstErr error
	for _, kind := range kindsFor(network) {
		found, err := c.addresses(ctx, name, kind)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		addrs = append(addrs, found...)
	}
	if len(addrs) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return addrs, nil
}

// kindsFor returns the record types that hold the addresses of a network.
func kindsFor(network string) []dnsmessage.Type {
	switch network {
	case networkIPv4:
		return []dnsmessage.Type{dnsmessage.TypeA}
	case networkIPv6:
		return []dnsmessage.Type{dnsmessage.TypeAAAA}
	default:
		return []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	}
}

// fullyQualified writes a host name with the dot of the root at its end,
// as a question carries it.
func fullyQualified(host string) string {
	if strings.HasSuffix(host, ".") {
		return host
	}
	return host + "."
}

// addresses asks for the records of one type under name and returns the
// addresses they hold, following aliases inside the answer.
func (c *Client) addresses(ctx context.Context, name dnsmessage.Name, kind dnsmessage.Type) ([]netip.Addr, error) {
	answers, err := c.ask(ctx, name, kind)
	if err != nil {
		return nil, err
	}
	owner := name.String()
	var addrs []netip.Addr
	for range maxAliases + 1 {
		next := ""
		for _, record := range answers {
			if !strings.EqualFold(record.Header.Name.String(), owner) {
				continue
			}
			switch body := record.Body.(type) {
			case *dnsmessage.AResource:
				addrs = append(addrs, netip.AddrFrom4(body.A))
			case *dnsmessage.AAAAResource:
				addrs = append(addrs, netip.AddrFrom16(body.AAAA))
			case *dnsmessage.CNAMEResource:
				next = body.CNAME.String()
			}
		}
		if len(addrs) > 0 || next == "" {
			break
		}
		owner = next
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %s has no %s record", ErrNoSuchName, strings.TrimSuffix(name.String(), "."), recordWord(kind))
	}
	return addrs, nil
}

// recordWord names a record type for a message.
func recordWord(kind dnsmessage.Type) string {
	if kind == dnsmessage.TypeAAAA {
		return "IPv6 address (AAAA)"
	}
	return "IPv4 address (A)"
}

// LookupAddr returns the names addr resolves back to, each with the dot of
// the root at its end as the operating system's resolver gives them. It
// satisfies the reverse resolvers of internal/scan and internal/names.
func (c *Client) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("%s is not an address: %w", output.EchoQuoted(addr), err)
	}
	name, err := dnsmessage.NewName(ReverseName(ip))
	if err != nil {
		return nil, err
	}
	answers, err := c.ask(ctx, name, dnsmessage.TypePTR)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, record := range answers {
		if pointer, ok := record.Body.(*dnsmessage.PTRResource); ok {
			names = append(names, pointer.PTR.String())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: %s resolves back to no name", ErrNoSuchName, ip)
	}
	return names, nil
}

// Parts of the names reverse lookups are asked under.
const (
	// reverseIPv4 ends the name of an IPv4 address (RFC 1035 section 3.5)
	// and reverseIPv6 that of an IPv6 address (RFC 3596 section 2.5).
	reverseIPv4 = "in-addr.arpa."
	reverseIPv6 = "ip6.arpa."
	// hexDigits are the digits an IPv6 address is spelt with there.
	hexDigits = "0123456789abcdef"
	// nibbleBits is the size of one of those digits and lowNibble the mask
	// that keeps one.
	nibbleBits = 4
	lowNibble  = 0x0f
)

// ReverseName returns the name a reverse lookup of ip is asked under: the
// four numbers of an IPv4 address in reverse order under in-addr.arpa (RFC
// 1035 section 3.5), or the thirty-two hexadecimal digits of an IPv6
// address in reverse order under ip6.arpa (RFC 3596 section 2.5).
func ReverseName(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	var b strings.Builder
	if ip.Is4() {
		octets := ip.As4()
		for i := len(octets) - 1; i >= 0; i-- {
			fmt.Fprintf(&b, "%d.", octets[i])
		}
		return b.String() + reverseIPv4
	}
	octets := ip.As16()
	for i := len(octets) - 1; i >= 0; i-- {
		b.WriteByte(hexDigits[octets[i]&lowNibble])
		b.WriteByte('.')
		b.WriteByte(hexDigits[octets[i]>>nibbleBits])
		b.WriteByte('.')
	}
	return b.String() + reverseIPv6
}

// ask puts one question to the servers in turn and returns the records of
// the first usable answer.
func (c *Client) ask(ctx context.Context, name dnsmessage.Name, kind dnsmessage.Type) ([]dnsmessage.Resource, error) {
	if len(c.Servers) == 0 {
		return nil, errors.New("no DNS server was named")
	}
	question := dnsmessage.Question{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	var lastErr error
	for _, server := range c.Servers {
		answers, err := c.askServer(ctx, server, question)
		if err == nil || errors.Is(err, ErrNoSuchName) {
			return answers, err
		}
		lastErr = fmt.Errorf("the DNS server %s: %w", server.Addr(), err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// askServer puts one question to one server, by datagram first and over
// TCP when the answer did not fit a datagram.
func (c *Client) askServer(ctx context.Context, server netip.AddrPort, question dnsmessage.Question) ([]dnsmessage.Resource, error) {
	// This is the real network. A test may come here for a server on a
	// loopback address only (see internal/realnet).
	realnet.MayReach("dnsclient: a question to a DNS server", server.Addr())
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	query, err := buildQuery(id, question)
	if err != nil {
		return nil, err
	}
	reply, err := exchange(ctx, "udp", server, query, readDatagram)
	if err != nil {
		return nil, err
	}
	answers, truncated, err := readAnswer(reply, id, question)
	if err != nil || !truncated {
		return answers, err
	}
	if reply, err = exchange(ctx, "tcp", server, withLength(query), readStream); err != nil {
		return nil, err
	}
	answers, _, err = readAnswer(reply, id, question)
	return answers, err
}

// randomID returns an identifier for a question that an outsider cannot
// guess, which RFC 5452 section 4.3 asks for so that a forged answer is
// unlikely to be taken for the real one.
func randomID() (uint16, error) {
	var raw [2]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(raw[:]), nil
}

// buildQuery writes the message that asks one question and wants the
// server to resolve it (RFC 1035 section 4.1.1).
func buildQuery(id uint16, question dnsmessage.Question) ([]byte, error) {
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}
	return message.Pack()
}

// withLength puts the length of a message before it, as TCP carries one
// (RFC 1035 section 4.2.2).
func withLength(message []byte) []byte {
	framed := make([]byte, lengthPrefix, lengthPrefix+len(message))
	binary.BigEndian.PutUint16(framed, uint16(len(message)))
	return append(framed, message...)
}

// exchange sends a query to a server over one connection and reads the
// reply with read. A datagram socket that is connected takes replies from
// that server alone, so nobody else's datagram is read as an answer.
func exchange(ctx context.Context, network string, server netip.AddrPort, query []byte, read func(net.Conn) ([]byte, error)) ([]byte, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, server.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	return read(conn)
}

// readDatagram reads one answer from a datagram socket.
func readDatagram(conn net.Conn) ([]byte, error) {
	buf := make([]byte, maxDatagram)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// readStream reads one answer from a TCP connection: its length, then the
// message of that length.
func readStream(conn net.Conn) ([]byte, error) {
	var prefix [lengthPrefix]byte
	if _, err := readFull(conn, prefix[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	if _, err := readFull(conn, message); err != nil {
		return nil, err
	}
	return message, nil
}

// readFull fills buf from conn.
func readFull(conn net.Conn, buf []byte) (int, error) {
	filled := 0
	for filled < len(buf) {
		n, err := conn.Read(buf[filled:])
		filled += n
		if err != nil {
			return filled, err
		}
	}
	return filled, nil
}

// readAnswer checks that a reply answers the question that was asked and
// returns its answer records. truncated reports that the server cut the
// answer to fit a datagram, so it must be asked again over TCP.
//
// A reply is the answer only when it carries the identifier of the query,
// is marked as a response and repeats the question (RFC 5452 section 9.1);
// anything else is refused, because a datagram can be forged.
func readAnswer(reply []byte, id uint16, question dnsmessage.Question) (answers []dnsmessage.Resource, truncated bool, err error) {
	var message dnsmessage.Message
	if err := message.Unpack(reply); err != nil {
		return nil, false, fmt.Errorf("its reply cannot be read: %w", err)
	}
	if !message.Response || message.ID != id || !repeats(message.Questions, question) {
		return nil, false, errors.New("its reply does not answer the question that was asked")
	}
	if message.Truncated {
		return nil, true, nil
	}
	switch message.RCode {
	case dnsmessage.RCodeSuccess:
		return message.Answers, false, nil
	case dnsmessage.RCodeNameError:
		return nil, false, fmt.Errorf("%w: %s", ErrNoSuchName, strings.TrimSuffix(question.Name.String(), "."))
	default:
		return nil, false, fmt.Errorf("it answered with an error of its own (%s)", message.RCode)
	}
}

// repeats reports whether a reply repeats the one question of the query.
func repeats(questions []dnsmessage.Question, asked dnsmessage.Question) bool {
	return len(questions) == 1 &&
		questions[0].Type == asked.Type && questions[0].Class == asked.Class &&
		strings.EqualFold(questions[0].Name.String(), asked.Name.String())
}
