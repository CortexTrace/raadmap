package targets

import (
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
)

// rangeSeparator splits the two ends of an address range.
const rangeSeparator = "-"

// cidrSeparator comes before the prefix length of a CIDR block.
const cidrSeparator = "/"

// maxOctet is the highest value an IPv4 octet may take.
const maxOctet = 255

// IPv6 range shorthand: the end may be the last 16-bit group in hexadecimal.
const (
	ipv6GroupBits  = 16
	ipv6GroupBytes = 2
	ipv6AddrBytes  = 16
)

// bitsPerByte is the number of bits in one byte of an address.
const bitsPerByte = 8

// span is a run of consecutive addresses of one family, both ends included.
type span struct {
	first, last netip.Addr
}

// count returns how many addresses the span holds.
func (s span) count() *big.Int {
	n := new(big.Int).Sub(addrValue(s.last), addrValue(s.first))
	return n.Add(n, big.NewInt(1))
}

// contains reports whether the span holds a. The zone of a is ignored.
func (s span) contains(a netip.Addr) bool {
	a = a.WithZone("")
	return a.BitLen() == s.first.BitLen() && s.first.WithZone("").Compare(a) <= 0 && a.Compare(s.last.WithZone("")) <= 0
}

// parseSpan reads an expression written with addresses: a CIDR block, a
// single address or a range. literal is false, with no error, when the
// expression is none of these and so must be a host name.
func parseSpan(expr string) (sp span, literal bool, err error) {
	if strings.Contains(expr, cidrSeparator) {
		sp, err = cidrSpan(expr)
		return sp, true, err
	}
	if addr, perr := netip.ParseAddr(expr); perr == nil {
		addr = addr.Unmap()
		return span{first: addr, last: addr}, true, nil
	}
	if strings.Contains(expr, rangeSeparator) && looksLikeRange(expr) {
		sp, err = rangeSpan(expr)
		return sp, true, err
	}
	return span{}, false, nil
}

// looksLikeRange reports whether the text before the dash is an IP
// address, which separates "10.0.0.1-5" from a host name with a hyphen.
func looksLikeRange(expr string) bool {
	start, _, _ := strings.Cut(expr, rangeSeparator)
	_, err := netip.ParseAddr(start)
	return err == nil
}

// Blocks a message shows as examples of how one is written, one in each
// family, both of addresses that are nobody's on the internet.
const (
	exampleBlockIPv4 = "192.168.1.0/24"
	exampleBlockIPv6 = "fd00::/64"
)

// mappedPrefixBits is the length of the prefix that marks an IPv4 address
// written inside an IPv6 one (::ffff:0:0/96, RFC 4291 section 2.5.5.2).
const mappedPrefixBits = 96

// cidrSpan returns every address in a block, network and broadcast
// included. A block of IPv4-mapped IPv6 addresses is read as the IPv4 block
// it stands for.
func cidrSpan(expr string) (span, error) {
	prefix, err := netip.ParsePrefix(expr)
	if err != nil {
		// The parser's own reason repeats the text in another notation,
		// so the message says what a block looks like instead.
		return span{}, fmt.Errorf("invalid CIDR block %s: write an address, a slash and the length of the prefix, for example %s or %s",
			output.EchoQuoted(expr), exampleBlockIPv4, exampleBlockIPv6)
	}
	addr, bits := prefix.Addr(), prefix.Bits()
	if addr.Is4In6() && bits >= mappedPrefixBits {
		addr, bits = addr.Unmap(), bits-mappedPrefixBits
	}
	prefix = netip.PrefixFrom(addr, bits).Masked()
	return span{first: prefix.Addr(), last: lastOf(prefix)}, nil
}

// lastOf returns the highest address of a masked prefix: its address with
// every host bit set.
func lastOf(prefix netip.Prefix) netip.Addr {
	b := prefix.Addr().AsSlice()
	for bit := prefix.Bits(); bit < len(b)*bitsPerByte; bit++ {
		b[bit/bitsPerByte] |= 1 << (bitsPerByte - 1 - bit%bitsPerByte)
	}
	last, _ := netip.AddrFromSlice(b)
	return last
}

// rangeSpan reads "a.b.c.d-e", "a.b.c.d-a.b.c.e", "x::y-z" and "x::y-x::z".
// Both ends must be the same family.
func rangeSpan(expr string) (span, error) {
	startText, endText, _ := strings.Cut(expr, rangeSeparator)
	start, err := netip.ParseAddr(startText)
	if err != nil {
		return span{}, fmt.Errorf("invalid range start in %s", output.EchoQuoted(expr))
	}
	start = start.Unmap()
	end, err := rangeEnd(start, endText)
	if err != nil {
		return span{}, fmt.Errorf("invalid range %s: %w", output.EchoQuoted(expr), err)
	}
	if end.Less(start) {
		return span{}, fmt.Errorf("invalid range %s: end is before start", output.EchoQuoted(expr))
	}
	return span{first: start, last: end}, nil
}

// rangeEnd reads the end of a range: a full address of the same family as
// start, or the last part of one (an IPv4 octet in decimal, an IPv6 16-bit
// group in hexadecimal).
func rangeEnd(start netip.Addr, text string) (netip.Addr, error) {
	if full, err := netip.ParseAddr(text); err == nil {
		full = full.Unmap()
		if full.Is4() != start.Is4() {
			return netip.Addr{}, errors.New("both ends must be the same address family")
		}
		return full.WithZone(start.Zone()), nil
	}
	if start.Is4() {
		octet, err := strconv.Atoi(text)
		if err != nil || octet < 0 || octet > maxOctet {
			return netip.Addr{}, errors.New("range end must be an octet 0-255 or an IPv4 address")
		}
		b := start.As4()
		b[3] = byte(octet)
		return netip.AddrFrom4(b), nil
	}
	group, err := strconv.ParseUint(text, 16, ipv6GroupBits)
	if err != nil {
		return netip.Addr{}, errors.New("range end must be a hexadecimal group 0-ffff or an IPv6 address")
	}
	b := start.As16()
	b[ipv6AddrBytes-ipv6GroupBytes] = byte(group >> bitsPerByte)
	b[ipv6AddrBytes-1] = byte(group)
	return netip.AddrFrom16(b).WithZone(start.Zone()), nil
}

// addrValue returns the address as an integer for counting.
func addrValue(a netip.Addr) *big.Int {
	return new(big.Int).SetBytes(a.AsSlice())
}
