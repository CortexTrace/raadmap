// Package ipproto names the protocol numbers an IPv4 header's protocol
// field and an IPv6 header's next-header field carry, for the IP protocol
// scan (-sO).
//
// The names are the keywords of the IANA registry of Assigned Internet
// Protocol Numbers, kept word for word in iana_protocols.tsv with where and
// when the registry was retrieved. The registry is in the public domain; nothing here comes
// from any other scanner.
package ipproto

import (
	_ "embed"
	"strconv"
	"strings"
)

// registry is the copy of the IANA registry this package reads.
//
//go:embed iana_protocols.tsv
var registry string

// Entry is what the registry says of one protocol number.
type Entry struct {
	// Number is the protocol number, 0 to 255.
	Number int
	// Keyword is the registry's short name, such as "TCP" or "IPv6-ICMP";
	// empty where the registry gives none.
	Keyword string
	// IPv6Extension marks a number the registry lists as an IPv6
	// extension header, which in IPv6 is a header of its own and not a
	// protocol on top of IP.
	IPv6Extension bool
}

// reservedKeyword is the keyword the registry gives the number it keeps
// back, 255.
const reservedKeyword = "Reserved"

// Number columns of a registry line.
const (
	colNumber = iota
	colKeyword
	colExtension
	columns
)

// entries holds every number, by number, and assigned says which of them
// the registry assigns.
var entries, assigned = parse(registry)

// parse reads the copy of the registry. A line it cannot read is a fault of
// the file, which the tests catch; it is skipped here.
func parse(text string) (table [Count]Entry, assigned [Count]bool) {
	for line := range strings.SplitSeq(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != columns {
			continue
		}
		n, err := strconv.Atoi(fields[colNumber])
		if err != nil || n < 0 || n >= len(table) {
			continue
		}
		table[n] = Entry{Number: n, Keyword: fields[colKeyword], IPv6Extension: fields[colExtension] == "Y"}
		assigned[n] = true
	}
	return table, assigned
}

// Lookup returns what the registry says of a protocol number, and false
// for a number it leaves unassigned or out of range.
func Lookup(n int) (Entry, bool) {
	if n < 0 || n >= len(entries) || !assigned[n] {
		return Entry{}, false
	}
	return entries[n], true
}

// Name returns the name a report gives a protocol number: the registry's
// keyword in lower case, with a space written as a hyphen so the name is
// one word in every format, such as "tcp", "ipv6-icmp" or "sctp". A number
// the registry gives no keyword, or keeps reserved, has the name "".
func Name(n int) string {
	e, ok := Lookup(n)
	if !ok || e.Keyword == "" || e.Keyword == reservedKeyword {
		return ""
	}
	return strings.ReplaceAll(strings.ToLower(e.Keyword), " ", "-")
}

// Count is how many protocol numbers there are: 0 to 255.
const Count = 256
