// Package fields reads one named field out of the answer a probe received
// from a service that is not a web server: the banner line a mail or file
// transfer server greets with, the software field of an SSH identification
// string, the version a MySQL server states in its handshake, the system
// description an SNMP agent returns, and the like.
//
// A fingerprint can be matched against such a field instead of the whole
// answer (package fingerprint, "parts"), which lets a pattern written for
// the field alone, anchored at its start and end, be used as it stands.
//
// Everything here is parsing of untrusted input. Every length a service
// states is checked against the bytes that actually arrived, every value is
// bounded, and a field that cannot be read is returned as "" with false.
package fields

import (
	"bytes"
	"encoding/binary"
)

// maxValueBytes bounds every field returned, so that a hostile answer
// cannot make one pattern run over an unbounded value.
const maxValueBytes = 1024

// Banner returns the first line of a greeting with the reply code a mail,
// news or file transfer server puts in front of its text taken off: "220 "
// or "220-" (SMTP, RFC 5321 s4.2; FTP, RFC 959 s4.2; NNTP, RFC 3977 s3.2),
// "+OK " (POP3, RFC 1939 s3) or "* OK ", "* PREAUTH " or "* BYE " (IMAP,
// RFC 9051 s7.1), followed in IMAP by an optional bracketed response code
// such as "[CAPABILITY ...]". The line ending is not part of the banner.
//
// A first line with none of these is no greeting of those protocols, and
// has no banner: every such server opens with its reply code, so an entry
// written for a banner is never matched against the answer of a service
// that speaks none of them, however its characters happen to fall.
func Banner(data []byte) (string, bool) {
	line := firstLine(data)
	if len(line) == 0 {
		return "", false
	}
	if rest, ok := cutReplyCode(line); ok {
		line = rest
	} else if rest, ok := cutPrefixAny(line, "+OK ", "+OK"); ok {
		line = rest
	} else if rest, ok := cutPrefixAny(line, "* OK ", "* PREAUTH ", "* BYE "); ok {
		line = skipResponseCode(rest)
	} else {
		return "", false
	}
	line = bytes.TrimSpace(line)
	return bounded(line), len(line) > 0
}

// firstLine returns data up to its first line feed, without a carriage
// return before it.
func firstLine(data []byte) []byte {
	line, _, _ := bytes.Cut(data, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r"))
}

// replyCodeDigits is the length of a mail or file transfer reply code.
const replyCodeDigits = 3

// cutReplyCode takes a three-digit reply code and the space or hyphen
// after it off the front of line.
func cutReplyCode(line []byte) ([]byte, bool) {
	if len(line) < replyCodeDigits+1 {
		return nil, false
	}
	for _, c := range line[:replyCodeDigits] {
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	if sep := line[replyCodeDigits]; sep != ' ' && sep != '-' {
		return nil, false
	}
	return line[replyCodeDigits+1:], true
}

// cutPrefixAny takes the first of prefixes that line starts with off it.
func cutPrefixAny(line []byte, prefixes ...string) ([]byte, bool) {
	for _, p := range prefixes {
		if rest, ok := bytes.CutPrefix(line, []byte(p)); ok {
			return rest, true
		}
	}
	return nil, false
}

// skipResponseCode drops a leading bracketed IMAP response code, such as
// "[CAPABILITY IMAP4rev1 ...] ", from the text of a greeting.
func skipResponseCode(text []byte) []byte {
	if len(text) == 0 || text[0] != '[' {
		return text
	}
	end := bytes.IndexByte(text, ']')
	if end < 0 {
		return text
	}
	return bytes.TrimLeft(text[end+1:], " ")
}

// sshPrefix starts every SSH identification string (RFC 4253 s4.2).
const sshPrefix = "SSH-"

// sshMaxPreamble is how many lines a server may send before its
// identification string before RaadMap stops looking for it.
const sshMaxPreamble = 20

// SSHSoftware returns what follows "SSH-protoversion-" in a server's
// identification string: the software version and, after a space, the
// comment, for example "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20" (RFC 4253 s4.2).
// Lines a server sends before the identification string are skipped.
func SSHSoftware(data []byte) (string, bool) {
	rest := data
	for range sshMaxPreamble {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		if after, ok := bytes.CutPrefix(line, []byte(sshPrefix)); ok {
			_, software, found := bytes.Cut(after, []byte("-"))
			if !found || len(software) == 0 {
				return "", false
			}
			return bounded(software), true
		}
		if len(rest) == 0 {
			break
		}
	}
	return "", false
}

// Telnet command bytes (RFC 854, "Telnet command structure", and RFC 855
// for subnegotiation).
const (
	telnetIAC  = 0xFF
	telnetSB   = 0xFA
	telnetSE   = 0xF0
	telnetWILL = 0xFB
	telnetDONT = 0xFE
)

// TelnetText returns the text of a telnet server's first answer with its
// option negotiation taken out (RFC 854 and RFC 855): every IAC command,
// with its option byte, and every subnegotiation. Leading and trailing white
// space is removed. It reports false when no text is left.
func TelnetText(data []byte) (string, bool) {
	var out []byte
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c != telnetIAC {
			out = append(out, c)
			continue
		}
		if i+1 >= len(data) {
			break
		}
		cmd := data[i+1]
		switch {
		case cmd == telnetIAC:
			out = append(out, telnetIAC)
			i++
		case cmd == telnetSB:
			end := bytes.Index(data[i+2:], []byte{telnetIAC, telnetSE})
			if end < 0 {
				i = len(data)
				continue
			}
			i += 2 + end + 1
		case cmd >= telnetWILL && cmd <= telnetDONT:
			i += 2
		default:
			i++
		}
	}
	out = bytes.TrimSpace(out)
	return bounded(out), len(out) > 0
}

// MySQL client/server protocol constants ("MySQL Client/Server Protocol",
// Connection Phase: Protocol::HandshakeV10 and ERR_Packet).
const (
	mysqlHeaderBytes = 4
	mysqlProtocol10  = 0x0A
	mysqlErrMarker   = 0xFF
	mysqlStateMarker = '#'
	mysqlStateBytes  = 5
	mysqlCodeBytes   = 2
)

// mysqlPayload returns the payload of the first packet of a MySQL answer,
// checked against the length its header states.
func mysqlPayload(data []byte) ([]byte, bool) {
	if len(data) < mysqlHeaderBytes+1 {
		return nil, false
	}
	n := int(data[0]) | int(data[1])<<8 | int(data[2])<<16
	payload := data[mysqlHeaderBytes:]
	if n == 0 || n > len(payload) {
		// A greeting that was cut short still names the server; keep what
		// arrived when the header's length runs past it.
		if n == 0 {
			return nil, false
		}
		return payload, true
	}
	return payload[:n], true
}

// MySQLVersion returns the server version string of a MySQL or MariaDB
// handshake (HandshakeV10: the protocol version byte 10, then the server
// version as a string ending in a zero byte), for example "8.0.36" or
// "5.5.5-10.11.6-MariaDB-0+deb12u1".
func MySQLVersion(data []byte) (string, bool) {
	payload, ok := mysqlPayload(data)
	if !ok || payload[0] != mysqlProtocol10 {
		return "", false
	}
	version, _, found := bytes.Cut(payload[1:], []byte{0})
	if !found || len(version) == 0 {
		return "", false
	}
	return bounded(version), true
}

// MySQLError returns the message of a MySQL error packet sent in place of
// the handshake (ERR_Packet: 0xFF, a two-byte error code, an optional "#"
// and five-character SQL state, then the message), for example "Host
// '10.0.0.5' is not allowed to connect to this MySQL server".
func MySQLError(data []byte) (string, bool) {
	payload, ok := mysqlPayload(data)
	if !ok || payload[0] != mysqlErrMarker || len(payload) < 1+mysqlCodeBytes {
		return "", false
	}
	msg := payload[1+mysqlCodeBytes:]
	if len(msg) > mysqlStateBytes && msg[0] == mysqlStateMarker {
		msg = msg[1+mysqlStateBytes:]
	}
	msg = bytes.TrimSpace(msg)
	return bounded(msg), len(msg) > 0
}

// DNSText returns the text of the first TXT record in the answer section of
// a DNS response, its character strings joined, for example the version a
// name server gives for "version.bind" (RFC 1035 s3.3.14 and s4.1). An
// answer read over TCP starts with a two-byte length (RFC 1035 s4.2.2),
// which is skipped when tcp is true.
func DNSText(data []byte, tcp bool) (string, bool) {
	if tcp {
		if len(data) < dnsLengthBytes {
			return "", false
		}
		data = data[dnsLengthBytes:]
	}
	return dnsFirstTXT(data)
}

// DNS message layout (RFC 1035 s4.1).
const (
	dnsLengthBytes   = 2
	dnsHeaderBytes   = 12
	dnsTypeTXT       = 16
	dnsPointerMask   = 0xC0
	dnsFixedRRBytes  = 10
	dnsQuestionFixed = 4
	dnsMaxLabels     = 128
)

// dnsFirstTXT walks a DNS message to the first TXT record of its answer
// section.
func dnsFirstTXT(msg []byte) (string, bool) {
	if len(msg) < dnsHeaderBytes {
		return "", false
	}
	questions := int(binary.BigEndian.Uint16(msg[4:6]))
	answers := int(binary.BigEndian.Uint16(msg[6:8]))
	off := dnsHeaderBytes
	for range questions {
		next, ok := dnsSkipName(msg, off)
		if !ok || next+dnsQuestionFixed > len(msg) {
			return "", false
		}
		off = next + dnsQuestionFixed
	}
	for range answers {
		next, ok := dnsSkipName(msg, off)
		if !ok || next+dnsFixedRRBytes > len(msg) {
			return "", false
		}
		kind := binary.BigEndian.Uint16(msg[next : next+2])
		size := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		start := next + dnsFixedRRBytes
		if start+size > len(msg) {
			return "", false
		}
		if kind == dnsTypeTXT {
			return dnsCharacterStrings(msg[start : start+size])
		}
		off = start + size
	}
	return "", false
}

// dnsSkipName returns the offset just past the domain name at off, which
// may end in a compression pointer (RFC 1035 s4.1.4).
func dnsSkipName(msg []byte, off int) (int, bool) {
	for range dnsMaxLabels {
		if off >= len(msg) {
			return 0, false
		}
		n := int(msg[off])
		switch {
		case n == 0:
			return off + 1, true
		case n&dnsPointerMask == dnsPointerMask:
			return off + 2, off+2 <= len(msg)
		default:
			off += 1 + n
		}
	}
	return 0, false
}

// dnsCharacterStrings joins the character strings of TXT record data
// (RFC 1035 s3.3.14), each a length octet and that many octets.
func dnsCharacterStrings(rdata []byte) (string, bool) {
	var out []byte
	for len(rdata) > 0 {
		n := int(rdata[0])
		if 1+n > len(rdata) {
			return "", false
		}
		out = append(out, rdata[1:1+n]...)
		rdata = rdata[1+n:]
	}
	out = bytes.TrimSpace(out)
	return bounded(out), len(out) > 0
}

// bounded returns b as a string of at most maxValueBytes bytes.
func bounded(b []byte) string {
	if len(b) > maxValueBytes {
		b = b[:maxValueBytes]
	}
	return string(b)
}
