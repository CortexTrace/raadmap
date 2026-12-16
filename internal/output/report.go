package output

import (
	"fmt"
	"io"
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
	return []string{FormatText, FormatJSONLines, FormatXML, FormatGrep}
}

// WriteReport renders the whole report in the named format (see the Format
// constants). JSON lines can also be written port by port while a scan runs,
// with Writer; the other formats need the finished scan. The text report
// uses the default TextOptions; call WriteReportWith to choose others.
func WriteReport(w io.Writer, format string, r Report) error {
	return WriteReportWith(w, format, r, TextOptions{})
}

// WriteReportWith is WriteReport with the text report's options chosen. text
// applies when format is FormatText; the other formats always carry
// everything a record holds and ignore it.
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
	// Untested is how many of the scan's ports were never tried on this
	// address: the scan skipped the address, or stopped before reaching
	// them. It is known only for an address the scan supplied a Host for.
	Untested int
}

// hiddenPorts counts the ports of one address in one state that have no
// record of their own, so a report can say how many it does not list.
type hiddenPorts struct {
	// State is StateClosed, StateFiltered or StateOpen.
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
		hosts = append(hosts, hostReport{Host: h, Untested: untested(h, r.Stats.Ports)})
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

// untested returns how many of the ports scanned on every address have no
// outcome on this one: the ports of the scan less those the address counts as
// open, closed or filtered. It is zero when the scan does not say how many
// ports it tried.
func untested(h Host, portsEach int) int {
	return max(portsEach-h.Open-h.Closed-h.Filtered, 0)
}

// sortRecords orders one address's records by port, then protocol.
func sortRecords(records []Record) {
	sort.SliceStable(records, func(i, j int) bool {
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
	for _, rec := range records {
		switch rec.State {
		case StateOpen:
			h.Open++
		case StateClosed:
			h.Closed++
		case StateFiltered:
			h.Filtered++
		}
	}
	if onlyHost && stats.Hosts <= 1 {
		h.Open = max(h.Open, stats.Open)
		h.Closed = max(h.Closed, stats.Closed)
		h.Filtered = max(h.Filtered, stats.Filtered)
	}
	h.Up = h.Open+h.Closed > 0
	return h
}

// hidden returns, for each state, how many of the address's ports are not
// among its records: closed first, then filtered, then open.
func (h hostReport) hidden() []hiddenPorts {
	shown := map[string]int{}
	for _, rec := range h.Records {
		shown[rec.State]++
	}
	totals := []hiddenPorts{
		{State: StateClosed, Count: h.Closed},
		{State: StateFiltered, Count: h.Filtered},
		{State: StateOpen, Count: h.Open},
	}
	var out []hiddenPorts
	for _, total := range totals {
		if rest := total.Count - shown[total.State]; rest > 0 {
			out = append(out, hiddenPorts{State: total.State, Count: rest})
		}
	}
	return out
}

// stateReason is the reason a port's state implies when the scanner recorded
// none: an open port accepted the connection, a closed one refused it and a
// filtered one gave no answer. A state it does not know implies none.
func stateReason(state string) string {
	switch state {
	case StateOpen:
		return ReasonConnected
	case StateClosed:
		return ReasonRefused
	case StateFiltered:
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

// unidentified reports whether a port's service is one nothing specific in
// the database matched: it carries the answers kept for describing it, or it
// is open and still unknown.
func unidentified(rec Record) bool {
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
	// untested is how many ports, over every listed address, were never
	// tried (see hostReport.Untested).
	untested int
}

// countHosts builds the tally of a report's addresses.
func countHosts(r Report, hosts []hostReport) hostTally {
	tally := hostTally{scanned: max(r.Stats.Hosts, len(hosts)), listed: len(hosts)}
	for _, h := range hosts {
		if h.Up {
			tally.up++
		}
		tally.untested += h.Untested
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
