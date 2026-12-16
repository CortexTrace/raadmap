package maker

import (
	"encoding/hex"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
)

// The layout of a 48-bit hardware address.
const (
	// addressBytes is the length of a hardware address in bytes.
	addressBytes = 6
	// addressBits is the same length in bits.
	addressBits = 48
	// groupDigits is the most hexadecimal digits one byte is written with.
	groupDigits = 2
	// dottedGroups and dottedDigits describe the form "3c22.fb01.0203":
	// three groups of four digits.
	dottedGroups = 3
	dottedDigits = 4
	// bareDigits is the length of an address written with no separator.
	bareDigits = 12
)

// The two flag bits in the first byte of a hardware address (RFC 9542
// section 2.1.1, "Special First Octet Bits").
const (
	// groupBit is set in an address that names a group of devices
	// (multicast and broadcast), never one device.
	groupBit = 0x01
	// localBit is set in a locally administered address: one chosen by
	// software or by an administrator, not taken from a maker's block.
	localBit = 0x02
)

// address is a 48-bit hardware address.
type address [addressBytes]byte

// parseAddress reads a hardware address in any of the forms operating
// systems and tools print: six groups separated by colons or hyphens
// (a group may drop its leading zero, as some neighbour tables do), three
// dotted groups of four digits, or twelve digits with no separator.
func parseAddress(s string) (address, bool) {
	s = strings.TrimSpace(s)
	switch {
	case strings.Contains(s, ":"):
		return parseGroups(strings.Split(s, ":"))
	case strings.Contains(s, "-"):
		return parseGroups(strings.Split(s, "-"))
	case strings.Contains(s, "."):
		return parseDotted(strings.Split(s, "."))
	default:
		return parseBare(s)
	}
}

// parseGroups reads six groups of one or two hexadecimal digits.
func parseGroups(groups []string) (address, bool) {
	var a address
	if len(groups) != addressBytes {
		return a, false
	}
	for i, group := range groups {
		if len(group) == 0 || len(group) > groupDigits {
			return a, false
		}
		if len(group) < groupDigits {
			group = "0" + group
		}
		if _, err := hex.Decode(a[i:i+1], []byte(group)); err != nil {
			return a, false
		}
	}
	return a, true
}

// parseDotted reads three groups of four hexadecimal digits.
func parseDotted(groups []string) (address, bool) {
	if len(groups) != dottedGroups {
		return address{}, false
	}
	for _, group := range groups {
		if len(group) != dottedDigits {
			return address{}, false
		}
	}
	return parseBare(strings.Join(groups, ""))
}

// parseBare reads twelve hexadecimal digits.
func parseBare(digits string) (address, bool) {
	var a address
	if len(digits) != bareDigits {
		return a, false
	}
	if _, err := hex.Decode(a[:], []byte(digits)); err != nil {
		return a, false
	}
	return a, true
}

// String writes the address in lower case with colons, the form
// output.Neighbour.HardwareAddress holds.
func (a address) String() string {
	const separator = ':'
	out := make([]byte, 0, addressBytes*(groupDigits+1))
	for i, b := range a {
		if i > 0 {
			out = append(out, separator)
		}
		out = hex.AppendEncode(out, []byte{b})
	}
	return string(out)
}

// value returns the address as one number, its first byte the most
// significant, so a block's prefix is the number shifted right.
func (a address) value() uint64 {
	var v uint64
	for _, b := range a {
		v = v<<8 | uint64(b)
	}
	return v
}

// kind says what sort of address a is: output.AddressLocal when it is
// locally administered, output.AddressUniversal when it comes from a
// maker's block, and empty when it names a group of devices and so no
// single one.
func (a address) kind() string {
	switch {
	case a[0]&groupBit != 0:
		return ""
	case a[0]&localBit != 0:
		return output.AddressLocal
	default:
		return output.AddressUniversal
	}
}

// Normalise returns a hardware address in lower case with colons, for
// example "3c:22:fb:01:02:03", whichever accepted form it was written in.
// The second result is false when the text is not a 48-bit hardware
// address.
func Normalise(hardwareAddress string) (string, bool) {
	a, ok := parseAddress(hardwareAddress)
	if !ok {
		return "", false
	}
	return a.String(), true
}

// Kind says whether a hardware address was assigned by a maker
// (output.AddressUniversal) or set locally (output.AddressLocal), from the
// address alone. It is empty for text that is not a hardware address and
// for a multicast or broadcast address, which names no single device.
func Kind(hardwareAddress string) string {
	a, ok := parseAddress(hardwareAddress)
	if !ok {
		return ""
	}
	return a.kind()
}
