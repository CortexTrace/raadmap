// Package output writes RaadMap's results. When a scan ends, WriteReport
// renders the whole scan as a readable text report, JSON lines, an XML
// document, the line form for line tools or an HTML page for a browser;
// docs/OUTPUT.md describes every format and field. While a scan runs, Writer can emit one JSON object
// per reported port on a line of its own, for a caller that wants results as
// they are found.
//
// Text a scanned service sent is untrusted. Every format passes each value
// through Sanitise, once, or an encoding with the same effect, and every
// line through Printable, so no control character or terminal escape
// sequence reaches a terminal and no file format is broken.
package output

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// Port states, for Record.State. This is the one place they are named: the
// scanner reports a port with these words and every format prints them.
const (
	// StateOpen marks a port that accepted the connection, or answered a
	// half-open scan's SYN with a SYN-ACK.
	StateOpen = "open"
	// StateClosed marks a port that refused the connection, or answered a
	// half-open scan's SYN with a reset.
	StateClosed = "closed"
	// StateFiltered marks a port that gave no answer, or that the network
	// reported unreachable.
	StateFiltered = "filtered"
	// StateOpenFiltered marks a UDP port that gave no answer at all. An open
	// UDP port is free to stay silent when it is sent something it does not
	// understand, and a filter that drops packets is silent too, so the
	// scan cannot tell which of the two it met. A TCP port is in this state
	// only after a FIN-ACK scan (-sM), whose probe an open port of some
	// systems drops, and an IP protocol after the IP protocol scan (-sO).
	StateOpenFiltered = "open|filtered"
	// StateUnfiltered marks a TCP port an ACK scan (-sA) reached: the host
	// answered its probe with a reset, so no filter stopped it. Whether
	// the port is open is not known: an open and a closed port answer the
	// probe alike.
	StateUnfiltered = "unfiltered"
)

// Record field values.
const (
	// ProtocolTCP, ProtocolUDP and ProtocolSCTP are the transports RaadMap
	// scans the ports of.
	ProtocolTCP  = "tcp"
	ProtocolUDP  = "udp"
	ProtocolSCTP = "sctp"
	// ProtocolIP marks a record of the IP protocol scan (-sO): its Port is
	// an IP protocol number, 0 to 255, and its Service the protocol's
	// name in the IANA registry.
	ProtocolIP = "ip"
	// ServiceUnknown is reported when no fingerprint matched.
	ServiceUnknown = "unknown"
	// EvidenceLabel marks evidence as the scanned service's own words, which
	// a reader must treat as untrusted input.
	EvidenceLabel = "service response (untrusted, quoted as received)"
	// EvidenceMaxBytes is how much of an answer is quoted.
	EvidenceMaxBytes = 256
)

// Record is one reported port: every open port, and a closed or filtered
// one when the scan was asked to report those as well.
type Record struct {
	// Host is the name the operator gave, or the address.
	Host string `json:"host"`
	// IP is the address scanned.
	IP string `json:"ip"`
	// Port, Protocol and State locate the result. Protocol is ProtocolTCP,
	// ProtocolUDP, ProtocolSCTP or ProtocolIP. State is StateOpen,
	// StateClosed, StateFiltered, StateOpenFiltered or, for a TCP port of
	// an ACK scan, StateUnfiltered; records of a port that is
	// not open exist only when the scan was asked for them, but for the
	// few silent UDP ports of a host that reports its closed ones (see
	// docs/OUTPUT.md).
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	// Service is the protocol, or ServiceUnknown.
	Service string `json:"service"`
	// Product, Version and OS come from the matching fingerprint.
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	OS      string `json:"os,omitempty"`
	// TLS is set when the port completed a TLS handshake.
	TLS *tlsinfo.Info `json:"tls,omitempty"`
	// FingerprintID names the database entry that matched.
	FingerprintID string `json:"fingerprint_id,omitempty"`
	// Via names the front server (for example a reverse proxy) that answered
	// GET / with its product only, when an HTTP follow-up then identified
	// the application behind it, which Product and Version name.
	Via *Via `json:"via,omitempty"`
	// StoppedOnBudget reports that identification stopped because the
	// per-port time budget ran out, so an "unknown" service or a missing
	// version may be the budget's doing rather than the service's.
	StoppedOnBudget bool `json:"stopped_on_budget,omitempty"`
	// KeptToOwnProtocol reports that the port is one industrial controllers
	// or raw printers use and, left unidentified by its own protocol, was
	// sent no probe written for another protocol.
	KeptToOwnProtocol bool `json:"kept_to_own_protocol,omitempty"`
	// Evidence quotes the answer behind the identification.
	Evidence *Evidence `json:"evidence,omitempty"`
	// Reason says why the port is reported in State; see the Reason constants.
	Reason string `json:"reason,omitempty"`
	// ServiceGuess is the service registered for the port, given only when
	// Service is ServiceUnknown. It is a guess from the port number, never
	// an identification.
	ServiceGuess string `json:"service_guess,omitempty"`
	// Info is a short extra detail for the version column, for example
	// "protocol 2.0".
	Info string `json:"info,omitempty"`
	// SSH and HTTP hold what the service states beyond product and version.
	SSH  *SSHInfo  `json:"ssh,omitempty"`
	HTTP *HTTPInfo `json:"http,omitempty"`
	// CPE holds the product identifiers (CPE 2.3) of everything the port
	// names, in this order: Product and Version, the front server in Via,
	// and the operating system the service states in OS.
	CPE []string `json:"cpe,omitempty"`
	// Vulnerabilities lists published vulnerabilities that may apply; see
	// Vulnerability for how far a match can be trusted. The formats that
	// write the list put it in reporting order (MoreUrgent) themselves.
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
	// VulnerabilitiesMatched is how many published vulnerabilities matched
	// the port's products in all. Vulnerabilities lists fewer when the
	// limit for one port cut the list, so a reader of the readable report,
	// the JSON lines, the XML or the HTML report can tell that entries were
	// left out. The
	// cut never removes a match known to be exploited. It is zero on a
	// port nothing matched.
	VulnerabilitiesMatched int `json:"vulnerabilities_matched,omitempty"`
	// VulnerabilitiesScoped is how many of VulnerabilitiesMatched carry a
	// scope (Vulnerability.Scope), listed or not.
	VulnerabilitiesScoped int `json:"vulnerabilities_scoped,omitempty"`
	// Conditional is how many published vulnerabilities were left out for
	// this port because their record is published under a condition the
	// scan neither established nor ruled out: only together with another
	// product such as one operating system, only for one edition or build,
	// or with no release named. None of them is a match, none is listed
	// and none is known to be exploited: a record of that kind that is
	// known to be exploited is in Vulnerabilities, with its condition. The
	// name is the one "vuln lookup -json" gives the same count.
	Conditional int `json:"conditional,omitempty"`
	// RuledOut lists the published vulnerabilities known to be exploited
	// whose condition the scan ruled out for this port, each with the
	// condition and what ruled it out. None of them is a match: none is in
	// Vulnerabilities and none is counted by VulnerabilitiesMatched. No
	// limit shortens the list. See ruledout.go.
	RuledOut []RuledOut `json:"ruled_out,omitempty"`
	// RuledOutTotal is how many published vulnerabilities the scan ruled
	// out for this port in all, known to be exploited or not. None of them
	// is a match. RuledOutKnownExploited of them are listed in RuledOut;
	// the rest are counted here and listed nowhere. The name is the one
	// "vuln lookup -json" gives the same count.
	RuledOutTotal int `json:"ruled_out_total,omitempty"`
	// RuledOutKnownExploited is how many entries RuledOut holds: the count
	// of the records known to be exploited that were ruled out, kept apart
	// from every count of matches. It is part of RuledOutTotal.
	RuledOutKnownExploited int `json:"ruled_out_known_exploited,omitempty"`
	// Answers quotes every probe's answer when no specific fingerprint
	// matched, so the service can be described to the database.
	Answers []Evidence `json:"answers,omitempty"`
}

// Via is the front server kept alongside the application behind it.
type Via struct {
	// Product is the front server's product, for example "Caddy".
	Product string `json:"product"`
	// Version is the front server's version, when it stated one.
	Version string `json:"version,omitempty"`
	// FingerprintID names the database entry that identified it.
	FingerprintID string `json:"fingerprint_id"`
}

// Evidence quotes part of the answer that led to the identification.
type Evidence struct {
	// Label is always EvidenceLabel.
	Label string `json:"label"`
	// Probe is the probe that drew the answer.
	Probe string `json:"probe"`
	// OverTLS reports whether the answer came inside a TLS session.
	OverTLS bool `json:"over_tls,omitempty"`
	// Data is the quoted answer.
	Data string `json:"data"`
	// Truncated reports whether the answer was longer than EvidenceMaxBytes.
	Truncated bool `json:"truncated"`
}

// NewEvidence quotes up to EvidenceMaxBytes of data. Printable ASCII is kept,
// but for a backslash, which is written \\; CR, LF and tab are written as
// \r, \n and \t, and any other byte as \xNN, so binary answers stay
// readable and the output stays valid UTF-8. It is the rule of Sanitise
// applied to bytes, so a quoted answer is sanitised text and is not
// sanitised a second time (see boundedQuoted).
func NewEvidence(probeID string, overTLS bool, data []byte) *Evidence {
	if len(data) == 0 {
		return nil
	}
	truncated := len(data) > EvidenceMaxBytes
	if truncated {
		data = data[:EvidenceMaxBytes]
	}
	return &Evidence{Label: EvidenceLabel, Probe: probeID, OverTLS: overTLS, Data: Quote(data), Truncated: truncated}
}

// Printable ASCII bounds.
const (
	firstPrintable = 0x20
	lastPrintable  = 0x7e
)

// Quote renders bytes as described in NewEvidence.
func Quote(data []byte) string {
	var b strings.Builder
	for _, c := range data {
		switch {
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\\':
			b.WriteString(`\\`)
		case c >= firstPrintable && c <= lastPrintable:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String()
}

// Writer emits JSON lines safely from several goroutines.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
	// run is the line that opens the run, written before the first line
	// of any other kind; nil for a Writer that writes no such line. opened
	// is set once it has been written.
	run    *RunInfo
	opened bool
}

// NewWriter returns a Writer on w that writes the lines it is given and
// nothing else.
func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w}
}

// NewRunWriter returns a Writer on w for the JSON lines of one run. The
// line that opens the run (see RunInfo) is written just before the first
// line the Writer is given, or by Finish when it was given none, so a run
// that is refused before it produced anything leaves nothing behind.
func NewRunWriter(w io.Writer, run RunInfo) *Writer {
	return &Writer{w: w, run: &run}
}

// Write emits one record, its vulnerabilities and its entries ruled out in
// reporting order (MoreUrgent) whatever order the record holds them in, the
// count of the entries ruled out equal to their number, and the count of
// every record ruled out no smaller than that. The record given is not
// changed.
func (w *Writer) Write(r Record) error {
	if len(r.Vulnerabilities) > 1 {
		r.Vulnerabilities = Sorted(r.Vulnerabilities)
	}
	if len(r.RuledOut) > 1 {
		r.RuledOut = SortedRuledOut(r.RuledOut)
	}
	r.RuledOutTotal = r.ruledOutTotal()
	r.RuledOutKnownExploited = r.ruledOutCount()
	return w.writeLine(r)
}

// Stats are the totals of a scan.
type Stats struct {
	// Hosts and Ports are the sizes of the scan.
	Hosts int
	Ports int
	// Open, Closed and Filtered count the outcomes of the TCP ports.
	Open     int
	Closed   int
	Filtered int
	// Unfiltered counts the TCP ports an ACK scan reached, a state no
	// other scan gives.
	Unfiltered int
	// OpenFiltered counts the TCP ports a FIN-ACK scan drew no answer
	// from, a state no other TCP scan gives.
	OpenFiltered int
	// UDPPorts is how many UDP ports were tried on each address; zero when
	// the scan tried none. UDP counts their outcomes over every address.
	UDPPorts int
	UDP      PortCounts
	// SCTPPorts is how many SCTP ports were tried on each address; zero
	// when the scan tried none.
	SCTPPorts int
	// SCTP counts the outcomes of the SCTP ports over every address.
	SCTP PortCounts
	// Protocols is how many IP protocol numbers were tried on each
	// address; zero when the scan tried none.
	Protocols int
	// ProtocolCounts counts the outcomes of the IP protocols over every
	// address.
	ProtocolCounts PortCounts
	// Elapsed is the wall-clock time of the scan.
	Elapsed time.Duration
	// HostDetails holds one entry per address scanned, in scan order.
	HostDetails []Host
}

// PortCounts counts the UDP ports of an address, or of a whole scan, by
// outcome; the same counts serve the SCTP ports and the IP protocols. The
// four add up to the ports that were tried.
type PortCounts struct {
	// Open is how many answered the request they were sent.
	Open int `json:"open"`
	// Closed is how many the host reported as having no listener (an ICMP
	// "port unreachable" message).
	Closed int `json:"closed"`
	// Filtered is how many a host or router on the way reported as
	// unreachable for another reason.
	Filtered int `json:"filtered"`
	// OpenFiltered is how many gave no answer of any kind.
	OpenFiltered int `json:"open_filtered"`
	// Unfiltered is how many an ACK scan reached; it serves the TCP counts
	// alone and is zero, and left out, in every other.
	Unfiltered int `json:"unfiltered,omitempty"`
}

// Add adds the counts of other to c, as the totals of a scan add up the
// counts of each address.
func (c *PortCounts) Add(other PortCounts) {
	c.Open += other.Open
	c.Closed += other.Closed
	c.Filtered += other.Filtered
	c.OpenFiltered += other.OpenFiltered
	c.Unfiltered += other.Unfiltered
}

// total is how many ports the counts cover.
func (c PortCounts) total() int {
	return c.Open + c.Closed + c.Filtered + c.OpenFiltered + c.Unfiltered
}

// Total is how many ports the counts cover: the four states added up.
func (c PortCounts) Total() int {
	return c.total()
}

// Unquote reverses Quote. It is used to replay stored observations.
func Unquote(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		if i+1 >= len(s) {
			return nil, fmt.Errorf("dangling escape at %d", i)
		}
		i++
		switch s[i] {
		case 'r':
			out = append(out, '\r')
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case '\\':
			out = append(out, '\\')
		case 'x':
			if i+2 >= len(s) {
				return nil, fmt.Errorf("short \\x escape at %d", i)
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return nil, fmt.Errorf("bad \\x escape at %d: %w", i, err)
			}
			out = append(out, byte(v))
			i += 2
		default:
			return nil, fmt.Errorf("unknown escape \\%c at %d", s[i], i)
		}
	}
	return out, nil
}
