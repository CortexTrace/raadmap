// Package jarm computes the JARM fingerprint of a TLS server: it sends ten
// TLS client hellos that differ in version, cipher list and order,
// extensions and their order, reads the server hello each draws, and sums
// up the ten choices the server made in 62 characters. Servers built from
// the same TLS stack and configuration choose the same way, so the
// fingerprint groups them, and a known fingerprint can name the software.
//
// The client hellos, the reading of each server hello and the hash follow
// the method of JARM, ported from its BSD-3-Clause implementation
// (THIRD_PARTY.md). Each connection ends after the server hello: no key
// exchange is completed and no application data is sent.
package jarm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

// Length of a JARM fingerprint and the value of one for a server that
// answered none of the client hellos.
const (
	Length = 62
	// Empty is the fingerprint of a server that never answered with a
	// server hello.
	Empty = "00000000000000000000000000000000000000000000000000000000000000"
)

// maxHello is how many bytes of a server's answer are read, as the
// original reads.
const maxHello = 1484

// Dialer opens a TCP connection to address.
type Dialer func(ctx context.Context, address string) (net.Conn, error)

// Fingerprint sends the ten client hellos to address, each on a connection
// of its own opened with dial, and returns the JARM fingerprint. serverName
// is sent in the server name extension, as the original sends the name or
// address it was given. timeout bounds each connection. When a connection
// times out the fingerprint is Empty, as the original's is; a refused
// connection or an answer that is not a server hello counts as no answer
// for that hello only.
func Fingerprint(ctx context.Context, dial Dialer, address, serverName string, timeout time.Duration) (string, error) {
	raw := make([]string, len(probes))
	for i, p := range probes {
		answer, err := exchange(ctx, dial, address, timeout, clientHello(p, serverName))
		switch {
		case ctx.Err() != nil:
			return "", ctx.Err()
		case errors.Is(err, os.ErrDeadlineExceeded):
			return Empty, nil
		case err != nil:
			raw[i] = emptyAnswer
		default:
			raw[i] = readServerHello(answer)
		}
	}
	return Hash(raw), nil
}

// exchange sends one client hello and reads what the server answers.
func exchange(ctx context.Context, dial Dialer, address string, timeout time.Duration, hello []byte) ([]byte, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(dctx, address)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, os.ErrDeadlineExceeded
		}
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(hello); err != nil {
		return nil, err
	}
	buf := make([]byte, maxHello)
	n, err := conn.Read(buf)
	if n == 0 && err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, os.ErrDeadlineExceeded
		}
		return nil, err
	}
	return buf[:n], nil
}

// emptyAnswer is the reading of a hello that drew no server hello.
const emptyAnswer = "|||"

// spec is one of the ten client hellos.
type spec struct {
	version  string // "TLS_1.1", "TLS_1.2" or "TLS_1.3"
	ciphers  string // "ALL" or "NO1.3"
	order    string // the order of the cipher list
	grease   bool
	rareALPN bool
	support  string // "1.2_SUPPORT", "1.3_SUPPORT" or "NO_SUPPORT"
	extOrder string // the order of the ALPN list and supported versions
}

// probes are the ten client hellos, in the order the fingerprint reads
// them.
var probes = []spec{
	{"TLS_1.2", "ALL", "FORWARD", false, false, "1.2_SUPPORT", "REVERSE"},
	{"TLS_1.2", "ALL", "REVERSE", false, false, "1.2_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "TOP_HALF", false, false, "NO_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "BOTTOM_HALF", false, true, "NO_SUPPORT", "FORWARD"},
	{"TLS_1.2", "ALL", "MIDDLE_OUT", true, true, "NO_SUPPORT", "REVERSE"},
	{"TLS_1.1", "ALL", "FORWARD", false, false, "NO_SUPPORT", "FORWARD"},
	{"TLS_1.3", "ALL", "FORWARD", false, false, "1.3_SUPPORT", "REVERSE"},
	{"TLS_1.3", "ALL", "REVERSE", false, false, "1.3_SUPPORT", "FORWARD"},
	{"TLS_1.3", "NO1.3", "FORWARD", false, false, "1.3_SUPPORT", "FORWARD"},
	{"TLS_1.3", "ALL", "MIDDLE_OUT", true, false, "1.3_SUPPORT", "REVERSE"},
}

// allCiphers is the cipher list of the "ALL" hellos; the "NO1.3" list is
// the same without the TLS 1.3 suites.
var allCiphers = []uint16{
	0x0016, 0x0033, 0x0067, 0xc09e, 0xc0a2, 0x009e, 0x0039, 0x006b, 0xc09f, 0xc0a3, 0x009f, 0x0045, 0x00be, 0x0088,
	0x00c4, 0x009a, 0xc008, 0xc009, 0xc023, 0xc0ac, 0xc0ae, 0xc02b, 0xc00a, 0xc024, 0xc0ad, 0xc0af, 0xc02c, 0xc072,
	0xc073, 0xcca9, 0x1302, 0x1301, 0xcc14, 0xc007, 0xc012, 0xc013, 0xc027, 0xc02f, 0xc014, 0xc028, 0xc030, 0xc060,
	0xc061, 0xc076, 0xc077, 0xcca8, 0x1305, 0x1304, 0x1303, 0xcc13, 0xc011, 0x000a, 0x002f, 0x003c, 0xc09c, 0xc0a0,
	0x009c, 0x0035, 0x003d, 0xc09d, 0xc0a1, 0x009d, 0x0041, 0x00ba, 0x0084, 0x00c0, 0x0007, 0x0004, 0x0005,
}

// tls13Ciphers are left out of the "NO1.3" list.
var tls13Ciphers = map[uint16]bool{0x1301: true, 0x1302: true, 0x1303: true, 0x1304: true, 0x1305: true}

// grease returns a random GREASE value (RFC 8701 s2).
func grease() []byte {
	b := randomBytes(1)[0] & 0xF0
	v := b | 0x0A
	return []byte{v, v}
}

// randomBytes returns n random bytes.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// reorder applies one of the orders of the original to a list.
func reorder[T any](list []T, order string) []T {
	n := len(list)
	var out []T
	switch order {
	case "REVERSE":
		for i := n - 1; i >= 0; i-- {
			out = append(out, list[i])
		}
	case "BOTTOM_HALF":
		if n%2 == 1 {
			out = append(out, list[n/2+1:]...)
		} else {
			out = append(out, list[n/2:]...)
		}
	case "TOP_HALF":
		if n%2 == 1 {
			out = append(out, list[n/2])
		}
		out = append(out, reorder(reorder(list, "REVERSE"), "BOTTOM_HALF")...)
	case "MIDDLE_OUT":
		middle := n / 2
		if n%2 == 1 {
			out = append(out, list[middle])
			for i := 1; i <= middle; i++ {
				out = append(out, list[middle+i], list[middle-i])
			}
		} else {
			for i := 1; i <= middle; i++ {
				out = append(out, list[middle-1+i], list[middle-i])
			}
		}
	default:
		out = append(out, list...)
	}
	return out
}

// clientHello builds one of the ten hellos.
func clientHello(p spec, host string) []byte {
	record, hello := []byte{0x16, 0x03, 0x03}, []byte{0x03, 0x03}
	switch p.version {
	case "TLS_1.3":
		record, hello = []byte{0x16, 0x03, 0x01}, []byte{0x03, 0x03}
	case "TLS_1.1":
		record, hello = []byte{0x16, 0x03, 0x02}, []byte{0x03, 0x02}
	}
	hello = append(hello, randomBytes(32)...)
	hello = append(hello, 32)
	hello = append(hello, randomBytes(32)...)
	suites := ciphers(p)
	hello = binary.BigEndian.AppendUint16(hello, uint16(len(suites)))
	hello = append(hello, suites...)
	hello = append(hello, 0x01, 0x00) // one compression method, null
	hello = append(hello, extensions(p, host)...)
	handshake := append([]byte{0x01, 0x00}, binary.BigEndian.AppendUint16(nil, uint16(len(hello)))...)
	handshake = append(handshake, hello...)
	record = binary.BigEndian.AppendUint16(record, uint16(len(handshake)))
	return append(record, handshake...)
}

// ciphers builds a hello's cipher suite list.
func ciphers(p spec) []byte {
	var list []uint16
	for _, c := range allCiphers {
		if p.ciphers == "NO1.3" && tls13Ciphers[c] {
			continue
		}
		list = append(list, c)
	}
	list = reorder(list, p.order)
	var out []byte
	if p.grease {
		out = append(out, grease()...)
	}
	for _, c := range list {
		out = binary.BigEndian.AppendUint16(out, c)
	}
	return out
}

// extensions builds a hello's extensions.
func extensions(p spec, host string) []byte {
	var all []byte
	if p.grease {
		all = append(all, grease()...)
		all = append(all, 0x00, 0x00)
	}
	all = append(all, serverName(host)...)
	all = append(all, 0x00, 0x17, 0x00, 0x00)                                                             // extended master secret
	all = append(all, 0x00, 0x01, 0x00, 0x01, 0x01)                                                       // max fragment length
	all = append(all, 0xff, 0x01, 0x00, 0x01, 0x00)                                                       // renegotiation info
	all = append(all, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19) // supported groups
	all = append(all, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00)                                                 // EC point formats
	all = append(all, 0x00, 0x23, 0x00, 0x00)                                                             // session ticket
	all = append(all, alpn(p)...)
	all = append(all, 0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
		0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01) // signature algorithms
	all = append(all, keyShare(p.grease)...)
	all = append(all, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01) // PSK key exchange modes
	if p.version == "TLS_1.3" || p.support == "1.2_SUPPORT" {
		all = append(all, supportedVersions(p)...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(all))), all...)
}

// serverName builds the server name extension.
func serverName(host string) []byte {
	out := []byte{0x00, 0x00}
	out = binary.BigEndian.AppendUint16(out, uint16(len(host)+5))
	out = binary.BigEndian.AppendUint16(out, uint16(len(host)+3))
	out = append(out, 0x00)
	out = binary.BigEndian.AppendUint16(out, uint16(len(host)))
	return append(out, host...)
}

// alpn builds the application protocol extension.
func alpn(p spec) []byte {
	protocols := []string{"http/0.9", "http/1.0", "http/1.1", "spdy/1", "spdy/2", "spdy/3", "h2", "h2c", "hq"}
	if p.rareALPN {
		protocols = []string{"http/0.9", "http/1.0", "spdy/1", "spdy/2", "spdy/3", "h2c", "hq"}
	}
	protocols = reorder(protocols, p.extOrder)
	var list []byte
	for _, s := range protocols {
		list = append(append(list, byte(len(s))), s...)
	}
	out := []byte{0x00, 0x10}
	out = binary.BigEndian.AppendUint16(out, uint16(len(list)+2))
	out = binary.BigEndian.AppendUint16(out, uint16(len(list)))
	return append(out, list...)
}

// keyShare builds the key share extension with one X25519 share of random
// bytes, behind a GREASE share when asked.
func keyShare(withGrease bool) []byte {
	var share []byte
	if withGrease {
		share = append(grease(), 0x00, 0x01, 0x00)
	}
	share = append(share, 0x00, 0x1d, 0x00, 0x20)
	share = append(share, randomBytes(32)...)
	out := []byte{0x00, 0x33}
	out = binary.BigEndian.AppendUint16(out, uint16(len(share)+2))
	out = binary.BigEndian.AppendUint16(out, uint16(len(share)))
	return append(out, share...)
}

// supportedVersions builds the supported versions extension.
func supportedVersions(p spec) []byte {
	versions := [][]byte{{0x03, 0x01}, {0x03, 0x02}, {0x03, 0x03}}
	if p.support != "1.2_SUPPORT" {
		versions = append(versions, []byte{0x03, 0x04})
	}
	versions = reorder(versions, p.extOrder)
	var list []byte
	if p.grease {
		list = append(list, grease()...)
	}
	for _, v := range versions {
		list = append(list, v...)
	}
	out := []byte{0x00, 0x2b}
	out = binary.BigEndian.AppendUint16(out, uint16(len(list)+1))
	out = append(out, byte(len(list)))
	return append(out, list...)
}

// readServerHello reads the cipher, version and extensions a server hello
// selects, as "cipher|version|alpn|extension-types", or emptyAnswer for an
// alert or anything else. An answer cut short reads as the original reads
// it.
func readServerHello(data []byte) (result string) {
	defer func() {
		if recover() != nil {
			result = emptyAnswer
		}
	}()
	if len(data) == 0 || data[0] == 21 {
		return emptyAnswer
	}
	if data[0] != 22 || data[5] != 2 {
		return emptyAnswer
	}
	helloLength := int(binary.BigEndian.Uint16(data[3:5]))
	counter := int(data[43])
	cipher := hex.EncodeToString(data[counter+44 : counter+46])
	version := hex.EncodeToString(data[9:11])
	exts, ok := readExtensions(data, counter, helloLength)
	if !ok {
		return emptyAnswer
	}
	return cipher + "|" + version + "|" + exts
}

// readExtensions reads the server hello's extensions: the selected ALPN
// protocol and the list of extension types.
func readExtensions(data []byte, counter, helloLength int) (result string, ok bool) {
	defer func() {
		if recover() != nil {
			result, ok = "|", true
		}
	}()
	switch {
	case data[counter+47] == 11:
		return "|", true
	case string(data[counter+50:counter+53]) == "\x0e\xac\x0b" || string(data[82:85]) == "\x0f\xf0\x0b":
		return "|", true
	case counter+42 >= helloLength:
		return "|", true
	}
	count := 49 + counter
	length := int(binary.BigEndian.Uint16(data[counter+47 : counter+49]))
	maximum := length + count - 1
	var types []string
	var values [][]byte
	for count < maximum {
		types = append(types, hex.EncodeToString(data[count:count+2]))
		extLength := int(binary.BigEndian.Uint16(data[count+2 : count+4]))
		if extLength == 0 {
			values = append(values, nil)
			count += 4
			continue
		}
		values = append(values, data[count+4:count+4+extLength])
		count += extLength + 4
	}
	selected := ""
	for i, t := range types {
		if t == "0010" {
			v := values[i]
			if len(v) > 3 {
				v = v[3:]
			} else {
				v = nil
			}
			if !utf8.Valid(v) {
				return "", false
			}
			selected = string(v)
			break
		}
	}
	return selected + "|" + strings.Join(types, "-"), true
}

// cipherOrder is the list a selected cipher's position is read from.
var cipherOrder = []string{
	"0004", "0005", "0007", "000a", "0016", "002f", "0033", "0035", "0039", "003c", "003d", "0041", "0045", "0067",
	"006b", "0084", "0088", "009a", "009c", "009d", "009e", "009f", "00ba", "00be", "00c0", "00c4", "c007", "c008",
	"c009", "c00a", "c011", "c012", "c013", "c014", "c023", "c024", "c027", "c028", "c02b", "c02c", "c02f", "c030",
	"c060", "c061", "c072", "c073", "c076", "c077", "c09c", "c09d", "c09e", "c09f", "c0a0", "c0a1", "c0a2", "c0a3",
	"c0ac", "c0ad", "c0ae", "c0af", "cc13", "cc14", "cca8", "cca9", "1301", "1302", "1303", "1304", "1305",
}

// Hash sums up the ten readings: for each, two hexadecimal digits for the
// position of the selected cipher in cipherOrder and one letter for the
// version, then the first 32 hexadecimal digits of the SHA-256 of every
// reading's ALPN and extension list.
func Hash(raw []string) string {
	allEmpty := true
	for _, r := range raw {
		if r != emptyAnswer {
			allEmpty = false
		}
	}
	if allEmpty {
		return Empty
	}
	var fuzzy, rest strings.Builder
	for _, r := range raw {
		parts := strings.SplitN(r, "|", 4)
		for len(parts) < 4 {
			parts = append(parts, "")
		}
		fuzzy.WriteString(cipherPosition(parts[0]))
		fuzzy.WriteString(versionLetter(parts[1]))
		rest.WriteString(parts[2])
		rest.WriteString(parts[3])
	}
	sum := sha256.Sum256([]byte(rest.String()))
	return fuzzy.String() + hex.EncodeToString(sum[:])[:32]
}

// cipherPosition returns the one-based position of cipher in cipherOrder
// as two hexadecimal digits, "00" for none, and one past the end for a
// cipher the list does not hold, as the original does.
func cipherPosition(cipher string) string {
	if cipher == "" {
		return "00"
	}
	count := 1
	for _, c := range cipherOrder {
		if c == cipher {
			break
		}
		count++
	}
	h := strconvHex(count)
	if len(h) < 2 {
		h = "0" + h
	}
	return h
}

// strconvHex writes n in lower-case hexadecimal.
func strconvHex(n int) string {
	const digits = "0123456789abcdef"
	if n == 0 {
		return "0"
	}
	var out []byte
	for ; n > 0; n /= 16 {
		out = append([]byte{digits[n%16]}, out...)
	}
	return string(out)
}

// versionLetter returns the letter of a selected version: "0" for none, and
// otherwise the letter of "abcdef" at the version's fourth digit (0303 is
// "d").
func versionLetter(version string) string {
	if len(version) < 4 {
		return "0"
	}
	i := int(version[3] - '0')
	if i < 0 || i >= len("abcdef") {
		return "0"
	}
	return string("abcdef"[i])
}
