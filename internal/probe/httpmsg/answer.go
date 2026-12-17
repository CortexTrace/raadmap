// Package httpmsg reads an HTTP/1.x answer out of the bytes a probe
// received: the status line, the header fields and the body (RFC 9112),
// and from an HTML body the page title and the generator meta element.
//
// Everything here is parsing of untrusted input. The parser never trusts a
// length the server states, stops at fixed limits, and tolerates an answer
// that was cut short, because a probe keeps only the first part of a long
// answer. Values are returned as received; a caller that reports one
// passes it through package safetext first (Title and Generator already
// do).
package httpmsg

import (
	"bytes"
	"net/textproto"
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Parsing limits.
const (
	// maxFields is how many header fields of one answer are kept.
	maxFields = 100
	// maxFieldNameBytes bounds a header field name.
	maxFieldNameBytes = 64
	// statusDigits is the length of an HTTP status code (RFC 9112 s4).
	statusDigits = 3
	// lowestStatus is the first valid status code (RFC 9110 s15).
	lowestStatus = 100
)

// statusLinePrefix starts every HTTP/1.x status line (RFC 9112 s4).
const statusLinePrefix = "HTTP/1."

// fieldNameExcluded lists the visible characters a header field name may
// not contain (the delimiters of RFC 9110 s5.6.2).
const fieldNameExcluded = `"(),/:;<=>?@[\]{}`

// Field is one header field as received.
type Field struct {
	// Name is the field name in canonical form, for example "Content-Type".
	Name string
	// Value is the field value with surrounding white space removed.
	Value string
}

// Answer is one HTTP/1.x response.
type Answer struct {
	// Minor is the minor protocol version: 0 for HTTP/1.0, 1 for HTTP/1.1.
	Minor int
	// Status is the three-digit status code.
	Status int
	// Fields are the header fields in the order received.
	Fields []Field
	// Body is what arrived of the content, with chunked transfer coding
	// removed. It may be cut short.
	Body []byte
}

// Parse reads an HTTP/1.x response. It reports false when data does not
// start with a status line.
func Parse(data []byte) (Answer, bool) {
	return parseWith(data, statusLinePrefix)
}

// Status line prefixes of the two protocols that borrowed HTTP's message
// format: RTSP (RFC 7826 s20.2.2, "RTSP/1.0") and SIP (RFC 3261 s7.2,
// "SIP/2.0").
const (
	rtspStatusPrefix = "RTSP/1."
	sipStatusPrefix  = "SIP/2."
)

// ParseRelated reads a response of HTTP/1.x or of RTSP or SIP, which share
// HTTP's status line, header fields and body. Minor is then the minor
// version of whichever protocol answered. It reports false when data starts
// with none of their status lines.
func ParseRelated(data []byte) (Answer, bool) {
	for _, prefix := range []string{statusLinePrefix, rtspStatusPrefix, sipStatusPrefix} {
		if a, ok := parseWith(data, prefix); ok {
			return a, true
		}
	}
	return Answer{}, false
}

// parseWith reads a response whose status line starts with prefix.
func parseWith(data []byte, prefix string) (Answer, bool) {
	line, rest := cutLine(data)
	minor, status, ok := parseStatusLine(line, prefix)
	if !ok {
		return Answer{}, false
	}
	a := Answer{Minor: minor, Status: status}
	for {
		line, rest = cutLine(rest)
		if len(line) == 0 {
			break
		}
		a.addFieldLine(line)
	}
	a.Body = rest
	if strings.Contains(strings.ToLower(a.Header("Transfer-Encoding")), "chunked") {
		a.Body = dechunk(rest)
	}
	return a, true
}

// cutLine returns the first line of data without its line ending, and what
// follows it. A line ends at LF; a CR before it is dropped (RFC 9112 s2.2
// lets a recipient accept a bare LF).
func cutLine(data []byte) (line, rest []byte) {
	i := bytes.IndexByte(data, '\n')
	if i < 0 {
		return bytes.TrimSuffix(data, []byte("\r")), nil
	}
	return bytes.TrimSuffix(data[:i], []byte("\r")), data[i+1:]
}

// parseStatusLine reads "<prefix>x SP status [SP reason]", where prefix is
// for example "HTTP/1.".
func parseStatusLine(line []byte, prefix string) (minor, status int, ok bool) {
	rest, found := bytes.CutPrefix(line, []byte(prefix))
	if !found || len(rest) < 2+statusDigits || rest[0] < '0' || rest[0] > '9' || rest[1] != ' ' {
		return 0, 0, false
	}
	code := rest[2 : 2+statusDigits]
	if len(rest) > 2+statusDigits && rest[2+statusDigits] != ' ' {
		return 0, 0, false
	}
	status, err := strconv.Atoi(string(code))
	if err != nil || status < lowestStatus {
		return 0, 0, false
	}
	return int(rest[0] - '0'), status, true
}

// addFieldLine adds one header line. A line that starts with a space or a
// tab continues the previous field (the obsolete line folding of RFC 9112
// s5.2). A line that is not "name: value" is ignored.
func (a *Answer) addFieldLine(line []byte) {
	if line[0] == ' ' || line[0] == '\t' {
		if n := len(a.Fields); n > 0 {
			a.Fields[n-1].Value = strings.TrimSpace(a.Fields[n-1].Value + " " + string(bytes.TrimSpace(line)))
		}
		return
	}
	name, value, found := bytes.Cut(line, []byte(":"))
	if !found || len(a.Fields) >= maxFields || !safetext.Token(string(name), maxFieldNameBytes, fieldNameExcluded) {
		return
	}
	a.Fields = append(a.Fields, Field{
		Name:  textproto.CanonicalMIMEHeaderKey(string(name)),
		Value: string(bytes.TrimSpace(value)),
	})
}

// Header returns the value of the first field called name, or "".
func (a Answer) Header(name string) string {
	want := textproto.CanonicalMIMEHeaderKey(name)
	for _, f := range a.Fields {
		if f.Name == want {
			return f.Value
		}
	}
	return ""
}

// HeaderValues returns the value of every field called name, in order.
func (a Answer) HeaderValues(name string) []string {
	want := textproto.CanonicalMIMEHeaderKey(name)
	var out []string
	for _, f := range a.Fields {
		if f.Name == want {
			out = append(out, f.Value)
		}
	}
	return out
}

// The redirection status codes that carry a Location (RFC 9110 s15.4).
const (
	statusMovedPermanently  = 301
	statusFound             = 302
	statusSeeOther          = 303
	statusTemporaryRedirect = 307
	statusPermanentRedirect = 308
)

// IsRedirect reports whether the status is one of the redirections that
// carry a Location (RFC 9110 s15.4).
func (a Answer) IsRedirect() bool {
	switch a.Status {
	case statusMovedPermanently, statusFound, statusSeeOther, statusTemporaryRedirect, statusPermanentRedirect:
		return true
	}
	return false
}

// lowestErrorStatus is the first status code that reports an error: 4xx
// are the client errors and 5xx the server errors (RFC 9110 s15.5, s15.6).
const lowestErrorStatus = 400

// IsError reports whether the status is a client or a server error
// (RFC 9110 s15.5 and s15.6). The body of such an answer is the page the
// server software writes itself when it has nothing to serve, which often
// names that software.
func (a Answer) IsError() bool {
	return a.Status >= lowestErrorStatus
}

// dechunk removes chunked transfer coding (RFC 9112 s7.1). It stops at the
// last-chunk, or wherever the data runs out or stops making sense, and
// returns the content read so far.
func dechunk(data []byte) []byte {
	var out []byte
	for len(data) > 0 {
		line, rest := cutLine(data)
		sizeText, _, _ := bytes.Cut(line, []byte(";"))
		size, err := strconv.ParseUint(string(bytes.TrimSpace(sizeText)), 16, 31)
		if err != nil || size == 0 {
			return out
		}
		if uint64(len(rest)) <= size {
			return append(out, rest...)
		}
		out = append(out, rest[:size]...)
		_, data = cutLine(rest[size:])
	}
	return out
}
