package output

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
)

// Values the formats share when they name a service.
const (
	// serviceTLS is Record.Service when only the TLS handshake succeeded.
	serviceTLS = "tls"
	// guessMark follows a service name that is a guess from the port number.
	guessMark = "?"
	// programName is how a report names the scanner.
	programName = "RaadMap"
)

// Formats lists the formats WriteReport accepts, in the order the
// documentation describes them.
func Formats() []string {
	return []string{FormatText, FormatJSONLines, FormatXML, FormatGrep, FormatHTML}
}

// WriteReport renders the whole report in the named format (see the Format
// constants). JSON lines can also be written port by port while a scan runs,
// with Writer; the other formats need the finished scan. The text report
// uses the default TextOptions; call WriteReportWith to choose others.
func WriteReport(w io.Writer, format string, r Report) error {
	return WriteReportWith(w, format, r, TextOptions{})
}

// WriteReportWith is WriteReport with the text report's options chosen. text
// applies when format is FormatText. The HTML report takes two things from
// it, the column of reasons and the limit on addresses that did not answer
// (see writeHTML); the other formats always carry everything a record holds
// and ignore it.
func WriteReportWith(w io.Writer, format string, r Report, text TextOptions) error {
	switch format {
	case FormatText:
		return WriteText(w, r, text)
	case FormatJSONLines:
		return writeJSONLines(w, r)
	case FormatXML:
		return writeXML(w, r)
	case FormatGrep:
		return writeGrep(w, r)
	case FormatHTML:
		return writeHTML(w, r, text)
	default:
		return fmt.Errorf("output format %q is not available; choose one of %s", format, strings.Join(Formats(), ", "))
	}
}

// hostReport is one address with the ports reported for it, the unit every
// host-by-host format prints.
type hostReport struct {
	Host
	// Records are this address's reported ports, lowest port first.
	Records []Record
	// Untested is how many of the scan's TCP ports were never tried on
	// this address: the scan skipped the address, or stopped before
	// reaching them. It is known only for an address the scan supplied a
	// Host for. UntestedUDP, UntestedSCTP and UntestedIP are the same for
	// its UDP ports, its SCTP ports and the IP protocols.
	Untested     int
	UntestedUDP  int
	UntestedSCTP int
	UntestedIP   int
}

// untestedOf returns how many ports of a transport were never tried on the
// address.
func (h hostReport) untestedOf(protocol string) int {
	switch protocol {
	case ProtocolUDP:
		return h.UntestedUDP
	case ProtocolSCTP:
		return h.UntestedSCTP
	case ProtocolIP:
		return h.UntestedIP
	}
	return h.Untested
}

// udp returns the address's UDP counts, all zero when it has none.
func (h Host) udp() PortCounts {
	if h.UDP == nil {
		return PortCounts{}
	}
	return *h.UDP
}

// countsOf returns the address's counts of one transport, all zero when the
// scan tried none of its ports. The TCP counts carry the unfiltered ports
// of an ACK scan in their own field.
func (h Host) countsOf(protocol string) PortCounts {
	var c *PortCounts
	switch protocol {
	case ProtocolTCP:
		return PortCounts{Open: h.Open, Closed: h.Closed, Filtered: h.Filtered, OpenFiltered: h.OpenFiltered, Unfiltered: h.Unfiltered}
	case ProtocolUDP:
		c = h.UDP
	case ProtocolSCTP:
		c = h.SCTP
	case ProtocolIP:
		c = h.Protocols
	}
	if c == nil {
		return PortCounts{}
	}
	return *c
}

// lanes lists the transports whose ports a report counts, in the order
// every format writes them: TCP, UDP, SCTP, then the IP protocols.
var lanes = []string{ProtocolTCP, ProtocolUDP, ProtocolSCTP, ProtocolIP}

// laneOf is the transport a record counts under: its own, or TCP for a
// record that names none RaadMap knows.
func laneOf(rec Record) string {
	if slices.Contains(lanes, rec.Protocol) {
		return rec.Protocol
	}
	return ProtocolTCP
}

// unanswered is how many of the address's ports, of every transport, drew no
// answer from the host itself.
func (h Host) unanswered() int {
	n := 0
	for _, protocol := range lanes {
		c := h.countsOf(protocol)
		n += c.Filtered + c.OpenFiltered
	}
	return n
}

// unitOf is what a transport's ports are called, one or many: an IP
// protocol scan counts protocols.
func unitOf(protocol string, n int) string {
	if protocol == ProtocolIP {
		return plural(n, "protocol", "protocols")
	}
	return plural(n, "port", "ports")
}

// hiddenPorts counts the ports of one address in one state that have no
// record of their own, so a report can say how many it does not list.
type hiddenPorts struct {
	// Protocol is ProtocolTCP, ProtocolUDP, ProtocolSCTP or ProtocolIP.
	Protocol string
	// State is StateClosed, StateUnfiltered, StateFiltered,
	// StateOpenFiltered or StateOpen.
	State string
	// Count is how many ports in State are not listed.
	Count int
}

// groupByHost arranges a report by address: the hosts of Stats.HostDetails in
// scan order, each with its records sorted by port. An address that has
// records but no entry in HostDetails (a report built without them) is added
// after those, with what its records alone show.
func groupByHost(r Report) []hostReport {
	hosts := make([]hostReport, 0, len(r.Stats.HostDetails))
	index := make(map[string]int, len(r.Stats.HostDetails))
	for _, h := range r.Stats.HostDetails {
		if _, seen := index[h.IP]; seen {
			continue
		}
		index[h.IP] = len(hosts)
		hosts = append(hosts, hostReport{Host: h, Untested: untested(h, r.Stats.Ports),
			UntestedUDP:  max(r.Stats.UDPPorts-h.udp().total(), 0),
			UntestedSCTP: max(r.Stats.SCTPPorts-h.countsOf(ProtocolSCTP).total(), 0),
			UntestedIP:   max(r.Stats.Protocols-h.countsOf(ProtocolIP).total(), 0)})
	}
	inferred := map[int]bool{}
	for _, rec := range r.Records {
		i, known := index[rec.IP]
		if !known {
			i = len(hosts)
			index[rec.IP] = i
			inferred[i] = true
			hosts = append(hosts, hostReport{Host: Host{IP: rec.IP}})
		}
		hosts[i].Records = append(hosts[i].Records, rec)
	}
	for i := range hosts {
		sortRecords(hosts[i].Records)
		if inferred[i] {
			hosts[i].Host = inferHost(hosts[i].Records, r.Stats, len(hosts) == 1)
		}
	}
	return hosts
}

// untested returns how many of the TCP ports scanned on every address have no
// outcome on this one: the ports of the scan less those the address counts as
// open, closed or filtered. It is zero when the scan does not say how many
// ports it tried.
func untested(h Host, portsEach int) int {
	return max(portsEach-h.Open-h.Closed-h.Filtered-h.Unfiltered-h.OpenFiltered, 0)
}

// sortRecords orders one address's records by transport, in the order of
// lanes (TCP, UDP, SCTP, then the IP protocols), and by port within each,
// so that a table of several transports reads as one block for each
// rather than ports and protocol numbers interleaved.
func sortRecords(records []Record) {
	sort.SliceStable(records, func(i, j int) bool {
		a, b := slices.Index(lanes, laneOf(records[i])), slices.Index(lanes, laneOf(records[j]))
		if a != b {
			return a < b
		}
		if records[i].Port != records[j].Port {
			return records[i].Port < records[j].Port
		}
		return records[i].Protocol < records[j].Protocol
	})
}

// inferHost describes an address from its records when the scan supplied no
// Host for it. When it is the only address of the scan, the scan's own totals
// are its totals; otherwise only the listed ports can be counted.
func inferHost(records []Record, stats Stats, onlyHost bool) Host {
	h := Host{IP: records[0].IP}
	if records[0].Host != records[0].IP {
		h.Name = records[0].Host
	}
	counts := map[string]*PortCounts{ProtocolTCP: {}, ProtocolUDP: {}, ProtocolSCTP: {}, ProtocolIP: {}}
	for _, rec := range records {
		counts[laneOf(rec)].add(rec.State)
	}
	if onlyHost && stats.Hosts <= 1 {
		counts[ProtocolTCP].atLeast(PortCounts{Open: stats.Open, Closed: stats.Closed, Filtered: stats.Filtered,
			OpenFiltered: stats.OpenFiltered, Unfiltered: stats.Unfiltered})
		counts[ProtocolUDP].atLeast(stats.UDP)
		counts[ProtocolSCTP].atLeast(stats.SCTP)
		counts[ProtocolIP].atLeast(stats.ProtocolCounts)
	}
	tcp := counts[ProtocolTCP]
	h.Open, h.Closed, h.Filtered, h.OpenFiltered, h.Unfiltered = tcp.Open, tcp.Closed, tcp.Filtered, tcp.OpenFiltered, tcp.Unfiltered
	if stats.UDPPorts > 0 || counts[ProtocolUDP].total() > 0 {
		h.UDP = counts[ProtocolUDP]
	}
	if stats.SCTPPorts > 0 || counts[ProtocolSCTP].total() > 0 {
		h.SCTP = counts[ProtocolSCTP]
	}
	if stats.Protocols > 0 || counts[ProtocolIP].total() > 0 {
		h.Protocols = counts[ProtocolIP]
	}
	for _, protocol := range lanes {
		if c := h.countsOf(protocol); c.Open+c.Closed+c.Unfiltered > 0 {
			h.Up = true
		}
	}
	return h
}

// atLeast raises each count to the one in other where that is higher.
func (c *PortCounts) atLeast(other PortCounts) {
	c.Open, c.Closed, c.Filtered = max(c.Open, other.Open), max(c.Closed, other.Closed), max(c.Filtered, other.Filtered)
	c.OpenFiltered, c.Unfiltered = max(c.OpenFiltered, other.OpenFiltered), max(c.Unfiltered, other.Unfiltered)
}

// add counts one port in the state it was reported in.
func (c *PortCounts) add(state string) {
	switch state {
	case StateOpen:
		c.Open++
	case StateClosed:
		c.Closed++
	case StateFiltered:
		c.Filtered++
	case StateOpenFiltered:
		c.OpenFiltered++
	case StateUnfiltered:
		c.Unfiltered++
	}
}

// hiddenStates is the order in which a report counts the ports of one
// transport it does not list.
var hiddenStates = []string{StateClosed, StateUnfiltered, StateFiltered, StateOpenFiltered, StateOpen}

// countIn returns the count of one state.
func (c PortCounts) countIn(state string) int {
	switch state {
	case StateOpen:
		return c.Open
	case StateClosed:
		return c.Closed
	case StateFiltered:
		return c.Filtered
	case StateOpenFiltered:
		return c.OpenFiltered
	case StateUnfiltered:
		return c.Unfiltered
	}
	return 0
}

// hidden returns, for each transport and state, how many of the address's
// ports are not among its records: the TCP ports first, then the UDP ports,
// the SCTP ports and the IP protocols, and within a transport in the order
// of hiddenStates.
func (h hostReport) hidden() []hiddenPorts {
	shown := map[hiddenPorts]int{}
	for _, rec := range h.Records {
		shown[hiddenPorts{Protocol: laneOf(rec), State: rec.State}]++
	}
	var out []hiddenPorts
	for _, protocol := range lanes {
		counts := h.countsOf(protocol)
		for _, state := range hiddenStates {
			key := hiddenPorts{Protocol: protocol, State: state}
			if rest := counts.countIn(state) - shown[key]; rest > 0 {
				out = append(out, hiddenPorts{Protocol: protocol, State: state, Count: rest})
			}
		}
	}
	return out
}

// reasonCount is how many ports of a group are in their state for one
// reason.
type reasonCount struct {
	reason string
	count  int
}

// hiddenReasons splits the filtered ports of a group that are not listed
// by their reason, when the address counts the ports the network rejected
// (Host.Rejected): each reason the network gave, less the listed ports
// that carry it, and the rest with the reason the state implies, the most
// common first. It returns nil for a group of another state, and for an
// address that counts no rejected port of the group's transport, whose
// hidden ports then have the one reason of hiddenReason. A reason is read
// from the scan or from a file --resume loads, which anyone may have
// edited, and is returned as read: each format makes it safe once, the
// readable report and the page in hiddenWhy, the XML in its own text type,
// since a second Sanitise would escape its backslashes twice.
func (h hostReport) hiddenReasons(scan string, group hiddenPorts) []reasonCount {
	rejected := h.Rejected[group.Protocol]
	if group.State != StateFiltered || len(rejected) == 0 {
		return nil
	}
	left := make(map[string]int, len(rejected))
	for reason, n := range rejected {
		left[reason] = n
	}
	for _, rec := range h.Records {
		if laneOf(rec) == group.Protocol && rec.State == StateFiltered && left[rec.Reason] > 0 {
			left[rec.Reason]--
		}
	}
	var out []reasonCount
	rest := group.Count
	for reason, n := range left {
		if n > 0 && rest > 0 {
			n = min(n, rest)
			out = append(out, reasonCount{reason: reason, count: n})
			rest -= n
		}
	}
	if rest > 0 {
		out = append(out, reasonCount{reason: stateReason(scan, StateFiltered, group.Protocol), count: rest})
	}
	slices.SortFunc(out, func(a, b reasonCount) int {
		if a.count != b.count {
			return b.count - a.count
		}
		return strings.Compare(a.reason, b.reason)
	})
	return out
}

// hiddenWhy says why the ports of a group that are not listed are in their
// state, for the words in brackets after their count: the one reason they
// share, or each reason with its count ("2 no-answer, 1 admin-prohibited").
// Each reason is made safe here (Sanitise), once, for the readable report
// and the page: one read from a --resume file may hold a control byte.
func (h hostReport) hiddenWhy(scan string, group hiddenPorts) string {
	reasons := h.hiddenReasons(scan, group)
	switch len(reasons) {
	case 0:
		return hiddenReason(scan, group.State, group.Protocol)
	case 1:
		return Sanitise(reasons[0].reason)
	}
	parts := make([]string, len(reasons))
	for i, r := range reasons {
		parts[i] = fmt.Sprintf("%d %s", r.count, Sanitise(r.reason))
	}
	return strings.Join(parts, ", ")
}

// stateReason is the reason a port's state implies when the scanner recorded
// none. For a TCP port, by the scan of the given type: an open port accepted
// the connection or answered SYN-ACK, a closed one refused or reset it, an
// unfiltered one reset an ACK and a filtered or open|filtered one gave no
// answer. For a UDP port: an open port answered, a closed one was reported
// unreachable by its host, a filtered one was reported unreachable by the
// network and an open|filtered one gave no answer. An SCTP port answered an
// INIT with an INIT-ACK or an ABORT; an IP protocol was answered in, or
// reported unreachable. A state it does not know implies none.
func stateReason(scan, state, protocol string) string {
	byState := map[string]map[string]string{
		ProtocolUDP:  {StateOpen: ReasonUDPResponse, StateClosed: ReasonPortUnreachable, StateFiltered: ReasonUnreachable, StateOpenFiltered: ReasonNoAnswer},
		ProtocolSCTP: {StateOpen: ReasonInitAck, StateClosed: ReasonAbort, StateFiltered: ReasonNoAnswer},
		ProtocolIP:   {StateOpen: ReasonProtocolResponse, StateClosed: ReasonProtocolUnreachable, StateFiltered: ReasonUnreachable, StateOpenFiltered: ReasonNoAnswer},
	}
	if reasons, ok := byState[protocol]; ok {
		return reasons[state]
	}
	switch state {
	case StateOpen:
		return wordsOf(scan).open
	case StateClosed:
		return wordsOf(scan).closed
	case StateUnfiltered:
		return ReasonReset
	case StateFiltered, StateOpenFiltered:
		return ReasonNoAnswer
	default:
		return ""
	}
}

// serviceLabel is the service column of a port: the identified protocol, with
// tunnel in front when it runs inside TLS, or the guess from the port number
// followed by a question mark when nothing was identified.
func serviceLabel(rec Record, tunnel string) string {
	name := rec.Service
	if name == "" {
		name = ServiceUnknown
	}
	if name == ServiceUnknown && rec.ServiceGuess != "" {
		return rec.ServiceGuess + guessMark
	}
	if rec.TLS != nil && name != serviceTLS && name != ServiceUnknown {
		return tunnel + name
	}
	return name
}

// distribution names the distribution build an SSH server states, for example
// "Debian 4": the distribution and, when given, its package revision.
func distribution(rec Record) string {
	if rec.SSH == nil || rec.SSH.Distribution == "" {
		return ""
	}
	return joinNonEmpty(" ", rec.SSH.Distribution, rec.SSH.PackageRevision)
}

// infoSeparator separates the parts of Record.Info.
const infoSeparator = ";"

// buildSaysTheComment reports whether the distribution build printed beside
// the version says everything an SSH server's comment does: the comment is
// the distribution's name, a hyphen and the package revision, and nothing
// more ("Debian-4" beside "Debian 4").
func buildSaysTheComment(rec Record) bool {
	if distribution(rec) == "" {
		return false
	}
	return strings.TrimSpace(rec.SSH.Comment) == rec.SSH.Distribution+"-"+rec.SSH.PackageRevision
}

// infoText is Record.Info less what the version column already says. An SSH
// server's comment ("Debian-4") is also the source of the distribution build
// printed beside the version ("Debian 4"), so a part of Info that repeats the
// comment is left out when that build says all of it. A comment that holds
// more than the build ("Debian-4 hardened") stays whole: the column never
// drops words a server sent.
func infoText(rec Record) string {
	if !buildSaysTheComment(rec) {
		return rec.Info
	}
	var kept []string
	for _, part := range strings.Split(rec.Info, infoSeparator) {
		if part = strings.TrimSpace(part); part != strings.TrimSpace(rec.SSH.Comment) {
			kept = append(kept, part)
		}
	}
	return joinNonEmpty(infoSeparator+" ", kept...)
}

// versionText is the version column of a port: product, version and the
// distribution build, then Record.Info and the operating system in brackets,
// for example "OpenSSH 9.6p1 Debian 4 (protocol 2.0)". The operating system is
// left out when the distribution already says it.
func versionText(rec Record) string {
	extra := []string{infoText(rec)}
	if rec.SSH == nil || !strings.EqualFold(rec.OS, rec.SSH.Distribution) {
		extra = append(extra, rec.OS)
	}
	text := joinNonEmpty(" ", rec.Product, rec.Version, distribution(rec))
	if detail := joinNonEmpty("; ", extra...); detail != "" {
		text = joinNonEmpty(" ", text, "("+detail+")")
	}
	return text
}

// identifiable reports whether a record is of a port RaadMap identifies
// the service of: a TCP or UDP port. An SCTP port is named by its
// registration alone and an IP protocol by the registry of protocols.
func identifiable(rec Record) bool {
	return rec.Protocol != ProtocolSCTP && rec.Protocol != ProtocolIP
}

// unidentified reports whether a port's service is one nothing specific in
// the database matched: it carries the answers kept for describing it, or it
// is open and still unknown.
func unidentified(rec Record) bool {
	if !identifiable(rec) {
		return false
	}
	if len(rec.Answers) > 0 {
		return true
	}
	return rec.State == StateOpen && (rec.Service == ServiceUnknown || rec.Service == "")
}

// elapsed is how long the scan took: the scanner's own measure, or the time
// between the report's start and finish when that is missing.
func elapsed(r Report) time.Duration {
	if r.Stats.Elapsed > 0 {
		return r.Stats.Elapsed
	}
	if r.Started.IsZero() || r.Finished.Before(r.Started) {
		return 0
	}
	return r.Finished.Sub(r.Started)
}

// hostTally counts the addresses of a report.
type hostTally struct {
	// scanned is how many addresses the scan covered.
	scanned int
	// listed is how many of them the report describes. It is fewer than
	// scanned only when the report was built without a Host per address, so
	// that addresses with no reported port are missing from it.
	listed int
	// up is how many of the listed addresses answered.
	up int
	// untested is how many TCP ports, over every listed address, were
	// never tried (see hostReport.Untested); untestedUDP, untestedSCTP and
	// untestedIP are the same for UDP ports, SCTP ports and IP protocols.
	untested     int
	untestedUDP  int
	untestedSCTP int
	untestedIP   int
}

// countHosts builds the tally of a report's addresses.
func countHosts(r Report, hosts []hostReport) hostTally {
	tally := hostTally{scanned: max(r.Stats.Hosts, len(hosts)), listed: len(hosts)}
	for _, h := range hosts {
		if h.Up {
			tally.up++
		}
		tally.untested += h.Untested
		tally.untestedUDP += h.UntestedUDP
		tally.untestedSCTP += h.UntestedSCTP
		tally.untestedIP += h.UntestedIP
	}
	return tally
}

// answered says how many addresses answered, for example "2 up". When the
// report does not describe every address it says how many it lists, because
// nothing is known of the others: "1 listed, 1 up".
func (c hostTally) answered() string {
	if c.listed < c.scanned {
		return fmt.Sprintf("%d listed, %d up", c.listed, c.up)
	}
	return fmt.Sprintf("%d up", c.up)
}

// summary says how many addresses were scanned and how many answered, for
// example "3 addresses (2 up)".
func (c hostTally) summary() string {
	return fmt.Sprintf("%d %s (%s)", c.scanned, plural(c.scanned, "address", "addresses"), c.answered())
}

// commandLine joins the arguments of the scan as one line, putting single
// quotes around an argument that holds a space so the words stay apart.
func commandLine(args []string) string {
	shown := make([]string, len(args))
	for i, arg := range args {
		if strings.ContainsAny(arg, " \t") {
			arg = "'" + arg + "'"
		}
		shown[i] = arg
	}
	return strings.Join(shown, " ")
}
