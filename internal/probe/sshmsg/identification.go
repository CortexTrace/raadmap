// Package sshmsg reads the two things an SSH server sends before any
// sign-in: its identification string (RFC 4253 section 4.2) and its key
// exchange initialisation message, SSH_MSG_KEXINIT (RFC 4253 section 7.1),
// which lists the algorithms the server offers.
//
// Everything here is parsing of untrusted input: every length the server
// states is checked against the bytes that actually arrived, every list
// and name is bounded, and every reported name is restricted to the
// visible US-ASCII characters the specification allows.
package sshmsg

import (
	"bytes"
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Identification string limits and markers (RFC 4253 s4.2).
const (
	// identPrefix starts the identification string.
	identPrefix = "SSH-"
	// MaxIdentBytes is the longest identification string the RFC allows,
	// line ending included.
	MaxIdentBytes = 255
	// maxPreambleLines is how many lines a server may send before its
	// identification string (the RFC allows such lines) before RaadMap
	// stops looking.
	maxPreambleLines = 20
	// maxFieldRunes bounds each reported field of the identification.
	maxFieldRunes = 120
)

// Identification is a parsed identification string,
// "SSH-protoversion-softwareversion SP comments".
type Identification struct {
	// Protocol is the protocol version, for example "2.0". A server that
	// also accepts the old protocol sends "1.99" (RFC 4253 s5.1).
	Protocol string
	// Software is the software version field, for example "OpenSSH_9.6p1".
	Software string
	// Comment is the optional comment field, for example "Debian-4".
	Comment string
	// Distribution and PackageRevision are read from Comment when it has
	// the form a known distribution's build uses; see distributions.
	Distribution    string
	PackageRevision string
}

// distributions are the operating system distributions whose OpenSSH
// builds were observed to name themselves in the comment field as
// "<Name>-<package revision>". Each was observed with tools/observe; the
// answers are kept in db/observations/openssh-*.yaml:
//
//	Debian 12     "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10"
//	Debian 13     "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4"
//	Ubuntu 24.04  "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"
//
// A comment that does not start with one of these names is reported as
// the comment only: guessing a distribution from arbitrary text would
// invent facts.
var distributions = []string{"Debian", "Ubuntu"}

// ParseIdentification finds the identification string in what a server
// sent first and returns it with the bytes that follow its line (the start
// of the binary packet stream). It reports false when no line starts with
// "SSH-" within the limits.
func ParseIdentification(data []byte) (id Identification, rest []byte, ok bool) {
	for range maxPreambleLines {
		end := bytes.IndexByte(data, '\n')
		line := data
		if end >= 0 {
			line, rest = data[:end], data[end+1:]
		} else {
			rest = nil
		}
		if bytes.HasPrefix(line, []byte(identPrefix)) {
			id, ok = parseIdentLine(line)
			return id, rest, ok
		}
		if end < 0 {
			break
		}
		data = rest
	}
	return Identification{}, nil, false
}

// parseIdentLine splits one identification line into its fields.
func parseIdentLine(line []byte) (Identification, bool) {
	if len(line) > MaxIdentBytes {
		line = line[:MaxIdentBytes]
	}
	text := strings.TrimRight(string(line[len(identPrefix):]), "\r")
	versions, comment, _ := strings.Cut(text, " ")
	protocol, software, found := strings.Cut(versions, "-")
	if !found || protocol == "" || software == "" {
		return Identification{}, false
	}
	id := Identification{
		Protocol: safetext.Clean(protocol, maxFieldRunes),
		Software: safetext.Clean(software, maxFieldRunes),
		Comment:  safetext.Clean(comment, maxFieldRunes),
	}
	id.Distribution, id.PackageRevision = distributionOf(id.Comment)
	return id, true
}

// distributionOf reads "<Name>-<revision>" for a known distribution name.
func distributionOf(comment string) (name, revision string) {
	for _, known := range distributions {
		if rest, found := strings.CutPrefix(comment, known+"-"); found && rest != "" {
			revision, _, _ = strings.Cut(rest, " ")
			return known, revision
		}
	}
	return "", ""
}
