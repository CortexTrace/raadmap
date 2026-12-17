package output

import (
	"fmt"
	"html/template"
	"strings"
	"time"
)

// This file builds the view the HTML report is laid out from: the whole
// page as plain strings and numbers, in the order the page shows them. The
// template only arranges it, so everything that decides what the page says
// is Go code that a test can read without a browser.
//
// Every string here that came from a scan has been through Sanitise, by
// clean or by one of the helpers the text report shares. The template
// escapes each for HTML on top of that.

// Words of the HTML report.
const (
	// htmlTitle follows the program's name in the page's title and heading.
	htmlTitle = "scan report"
	// The ways ports are tried, as the head of the page names them: one
	// for each kind of TCP scan (Report.Scan) and one for UDP.
	htmlMethodConnect = "A TCP connection to each TCP port"
	htmlMethodSYN     = "A half-open probe to each TCP port: a SYN, and a reset from RaadMap when the port answers with a SYN-ACK"
	htmlMethodUDP     = "A UDP datagram to each UDP port"
	htmlMethodACK     = "An ACK to each TCP port, which says whether a filter lets it through and not whether the port is open"
	htmlMethodWindow  = "An ACK to each TCP port, read for the window of the reset that answers it"
	htmlMethodMaimon  = "A segment with FIN and ACK set to each TCP port"
	htmlMethodSCTP    = "An SCTP INIT to each SCTP port"
	htmlMethodIP      = "A packet of each IP protocol, to learn which protocols the host speaks"
	// htmlNoPorts stands for the ports of a run that tried none.
	htmlNoPorts = "None: the run only looked for the hosts that answer"
	// htmlTargetsListed is how many targets the head of the page names one
	// by one. The table of hosts names every one.
	htmlTargetsListed = 12
	// htmlCredits closes the page.
	htmlCredits = "RaadMap is an open-source network scanner released under the Apache License 2.0. " +
		"It is made by Hassan A., Security Engineer, CortexTrace, and the CortexTrace team."
	// htmlUntrusted reminds the reader whose words the page quotes.
	htmlUntrusted = "Names, banners, certificates and every other text a scanned host sent are quoted as received " +
		"and are untrusted. Characters that do not print are written as escapes such as \\n, \\xNN and \\u{N}, " +
		"and a backslash as \\\\."
	// htmlMachineTime is how a moment is written for programs, beside the
	// form a person reads.
	htmlMachineTime = time.RFC3339
)

// htmlPage is everything the HTML report shows.
type htmlPage struct {
	// Program and Version name the scanner; Title is the page's title.
	Program, Version, Title string
	// Style, Script and Policy are the page's style sheet, its script and
	// the policy that allows those two alone. They are set by writeHTML
	// from the files of this package and never from a scan.
	Style  template.CSS
	Script template.JS
	Policy string
	// Run holds the lines at the head of the page: the command line, the
	// times, the targets and the settings.
	Run []htmlField
	// Started and Finished are the bounds of the scan, for the heading.
	Started, Finished htmlMoment
	// Figures are the totals shown as large numbers.
	Figures []htmlFigure
	// Severities counts the listed vulnerabilities by severity, most
	// severe first. It is empty when none is listed.
	Severities []htmlSeverityCount
	// SeverityNote says how many matches the lists leave out, when a limit
	// cut any.
	SeverityNote string
	// UDP reports that the scan tried UDP ports, which adds a column for
	// ports between open and filtered to the table of hosts.
	UDP bool
	// Hosts are the addresses the page describes, in scan order.
	Hosts []htmlHost
	// NotListed says how many addresses that did not answer have no row.
	NotListed string
	// Caveats say what can have left the results incomplete; Notes are the
	// other closing remarks; Notices are those the sources of the data
	// shown ask for.
	Caveats, Notes, Notices []string
	// Untrusted and Credits are the two paragraphs that close the page.
	Untrusted, Credits string
}

// htmlField is one labelled line: a label of RaadMap's own and one value
// or several.
type htmlField struct {
	// Label names the line.
	Label string
	// Values are its values, each on a row of its own.
	Values []string
	// Code reports that the values are identifiers or text as typed, shown
	// in a fixed-width face.
	Code bool
}

// htmlMoment is a moment in the two forms the page writes it in.
type htmlMoment struct {
	// Text is the form a person reads, and Machine the form of RFC 3339.
	// Both are empty for a moment that was not recorded.
	Text, Machine string
}

// htmlFigure is one total of the scan, shown as a large number.
type htmlFigure struct {
	// Value is the number and Label what it counts.
	Value int
	Label string
	// Detail is a short line under the label, or "".
	Detail string
	// Tone picks the colour of the number: one of the tone constants.
	Tone string
}

// Tones of a figure. Each is the name of a class of the style sheet.
const (
	toneNeutral = "neutral"
	toneGood    = "good"
	toneWarn    = "warn"
	toneAlert   = "alert"
)

// clean makes a value a scanned host supplied safe to show: Sanitise writes
// every character that does not print as a visible escape. HTML's own
// characters are left to the template, which escapes them for the place
// each value is written to.
func clean(s string) string {
	return Sanitise(s)
}

// cleanAll is clean for a list.
func cleanAll(list []string) []string {
	out := make([]string, len(list))
	for i, item := range list {
		out[i] = clean(item)
	}
	return out
}

// newHTMLPage builds the view of a report.
func newHTMLPage(r Report, o TextOptions) htmlPage {
	hosts := groupByHost(r)
	listed, unlisted := withoutSilent(hosts, o.silentHostLimit())
	tally := countHosts(r, hosts)
	notes, notices := splitNotices(r)
	page := htmlPage{
		Program:   programName,
		Version:   clean(r.Version),
		Title:     joinNonEmpty(" ", programName, htmlTitle),
		Run:       runFields(r, hosts, tally),
		Started:   moment(r.Started),
		Finished:  moment(r.Finished),
		Figures:   figures(r, tally),
		UDP:       triedUDP(r),
		Hosts:     make([]htmlHost, len(listed)),
		Notes:     notes,
		Notices:   notices,
		Untrusted: htmlUntrusted,
		Credits:   htmlCredits,
	}
	page.Severities, page.SeverityNote = severityCounts(r.Records)
	for i, h := range listed {
		page.Hosts[i] = newHTMLHost(h, i+1, r)
	}
	if unlisted > 0 {
		page.NotListed = fmt.Sprintf("Not listed: %d %s that did not answer; the JSON lines and XML reports list every one.",
			unlisted, plural(unlisted, "address", "addresses"))
	}
	for _, caveat := range r.Caveats {
		page.Caveats = append(page.Caveats, clean(StartOfLine(caveat.Text)))
	}
	return page
}

// splitNotices returns the closing notes of a report in two lists: the
// notices the sources of its data ask for (Report.SourceNotices), and every
// other note. The page gives the notices a section of their own, so none is
// printed twice.
func splitNotices(r Report) (notes, notices []string) {
	isNotice := make(map[string]bool, len(r.SourceNotices))
	for _, notice := range r.SourceNotices {
		isNotice[notice] = true
		notices = append(notices, clean(StartOfLine(notice)))
	}
	for _, note := range r.Notes {
		if !isNotice[note] {
			notes = append(notes, clean(StartOfLine(note)))
		}
	}
	return notes, notices
}

// scanTime is the moment a report measures a certificate's remaining life
// from: when the scan finished, or started when that is not recorded.
func scanTime(r Report) time.Time {
	if !r.Finished.IsZero() {
		return r.Finished
	}
	return r.Started
}

// moment writes a time in both forms, or neither when it was not recorded.
func moment(t time.Time) htmlMoment {
	if t.IsZero() {
		return htmlMoment{}
	}
	return htmlMoment{Text: t.Format(textTimeLayout), Machine: t.Format(htmlMachineTime)}
}

// runFields builds the lines at the head of the page: the command line as
// it was given, how long the scan took, the targets and the settings.
func runFields(r Report, hosts []hostReport, tally hostTally) []htmlField {
	var fields []htmlField
	if len(r.Args) > 0 {
		fields = append(fields, htmlField{Label: "Command", Values: []string{clean(commandLine(r.Args))}, Code: true})
	}
	if took := elapsed(r); took > 0 {
		fields = append(fields, htmlField{Label: "Elapsed", Values: []string{took.Round(time.Millisecond).String()}})
	}
	fields = append(fields, htmlField{Label: "Targets", Values: []string{targetsText(hosts, tally)}})
	fields = append(fields, htmlField{Label: "Ports tried on each address", Values: portsText(r)})
	if methods := scanMethods(r); len(methods) > 0 {
		fields = append(fields, htmlField{Label: "Method", Values: methods})
	}
	return fields
}

// triedTCP reports whether the scan tried TCP ports.
func triedTCP(r Report) bool {
	return r.Stats.Ports > 0 || len(r.ScannedPorts) > 0 || r.Stats.Open+r.Stats.Closed+r.Stats.Filtered > 0
}

// triedUDP reports whether the scan tried UDP ports.
func triedUDP(r Report) bool {
	return r.Stats.UDPPorts > 0 || len(r.ScannedUDPPorts) > 0 || r.Stats.UDP.total() > 0
}

// triedSCTP reports whether the scan tried SCTP ports.
func triedSCTP(r Report) bool {
	return r.Stats.SCTPPorts > 0 || len(r.ScannedSCTPPorts) > 0 || r.Stats.SCTP.total() > 0
}

// triedIP reports whether the scan tried IP protocols.
func triedIP(r Report) bool {
	return r.Stats.Protocols > 0 || len(r.ScannedProtocols) > 0 || r.Stats.ProtocolCounts.total() > 0
}

// triedOthers reports whether the scan tried any port that is not TCP.
func triedOthers(r Report) bool {
	return triedUDP(r) || triedSCTP(r) || triedIP(r)
}

// scanMethods says how the ports were tried, one line for each transport
// the scan tried: the TCP ports by connection or half-open, as the report's
// scan type says, and the UDP ports by datagram.
func scanMethods(r Report) []string {
	var methods []string
	if triedTCP(r) {
		method := map[string]string{ScanSYN: htmlMethodSYN, ScanACK: htmlMethodACK, ScanWindow: htmlMethodWindow, ScanMaimon: htmlMethodMaimon}[scanTypeOf(r)]
		if method == "" {
			method = htmlMethodConnect
		}
		methods = append(methods, method)
	}
	if triedUDP(r) {
		methods = append(methods, htmlMethodUDP)
	}
	if triedSCTP(r) {
		methods = append(methods, htmlMethodSCTP)
	}
	if triedIP(r) {
		methods = append(methods, htmlMethodIP)
	}
	return methods
}

// targetsText says how many addresses were scanned and names the first of
// them, for example "3 addresses (2 up): localhost (127.0.0.1), ::1 and 1
// more".
func targetsText(hosts []hostReport, tally hostTally) string {
	shown := hosts[:min(len(hosts), htmlTargetsListed)]
	names := make([]string, len(shown))
	for i, h := range shown {
		names[i] = hostTitle(h.Host)
	}
	return joinNonEmpty(": ", tally.summary(), listText(names, len(hosts)-len(shown)))
}

// portsText says how many ports were tried on each address and which, for
// example "1000 (1-996,3000,5000,6379,8443)". A scan that tried UDP ports
// has a line for each transport, each named: "2 TCP (22,80)" and "3 UDP
// (53,123,161)".
func portsText(r Report) []string {
	if !triedOthers(r) {
		tried := max(r.Stats.Ports, len(r.ScannedPorts))
		if tried == 0 {
			return []string{htmlNoPorts}
		}
		return []string{triedText(tried, "", r.ScannedPorts)}
	}
	var lines []string
	if triedTCP(r) {
		lines = append(lines, triedText(max(r.Stats.Ports, len(r.ScannedPorts)), "TCP", r.ScannedPorts))
	}
	if triedUDP(r) {
		lines = append(lines, triedText(max(r.Stats.UDPPorts, len(r.ScannedUDPPorts)), "UDP", r.ScannedUDPPorts))
	}
	if triedSCTP(r) {
		lines = append(lines, triedText(max(r.Stats.SCTPPorts, len(r.ScannedSCTPPorts)), "SCTP", r.ScannedSCTPPorts))
	}
	if triedIP(r) {
		lines = append(lines, triedText(max(r.Stats.Protocols, len(r.ScannedProtocols)), "IP protocols", r.ScannedProtocols))
	}
	return lines
}

// triedText is one line of portsText: the count, the transport when it is
// named, and the ports when the report lists them.
func triedText(tried int, transport string, ports []int) string {
	text := joinNonEmpty(" ", fmt.Sprintf("%d", tried), transport)
	if ranges := compactRanges(ports); ranges != "" {
		text += " (" + ranges + ")"
	}
	return text
}

// figures builds the totals of the scan. Each is the figure the other
// formats give: the hosts from the tally of addresses, the ports of each
// transport from the scan's own totals, the services and the
// vulnerabilities from the count the readable report closes with, split
// the way its closing line splits them.
func figures(r Report, tally hostTally) []htmlFigure {
	c := count(r.Records)
	down := tally.listed - tally.up
	list := []htmlFigure{
		{Value: tally.up, Label: plural(tally.up, "host up", "hosts up"), Tone: toneGood,
			Detail: fmt.Sprintf("of %d %s scanned", tally.scanned, plural(tally.scanned, "address", "addresses"))},
		{Value: down, Label: plural(down, "host down", "hosts down"), Tone: toneNeutral, Detail: downDetail(tally)},
	}
	udp := triedUDP(r)
	if !triedOthers(r) || triedTCP(r) {
		label := plural(r.Stats.Open, "open port", "open ports")
		if triedOthers(r) {
			label = plural(r.Stats.Open, "open TCP port", "open TCP ports")
		}
		tcp := PortCounts{Closed: r.Stats.Closed, Filtered: r.Stats.Filtered, Unfiltered: r.Stats.Unfiltered, OpenFiltered: r.Stats.OpenFiltered}
		list = append(list, htmlFigure{Value: r.Stats.Open, Label: label, Tone: toneNeutral, Detail: notOpenText(tcp)})
	}
	if triedSCTP(r) {
		c := r.Stats.SCTP
		list = append(list, htmlFigure{Value: c.Open, Label: plural(c.Open, "open SCTP port", "open SCTP ports"), Tone: toneNeutral, Detail: notOpenText(c)})
	}
	if triedIP(r) {
		c := r.Stats.ProtocolCounts
		list = append(list, htmlFigure{Value: c.Open, Label: plural(c.Open, "IP protocol spoken", "IP protocols spoken"), Tone: toneNeutral, Detail: notOpenText(c)})
	}
	if udp {
		u := r.Stats.UDP
		list = append(list, htmlFigure{Value: u.Open, Label: plural(u.Open, "open UDP port", "open UDP ports"), Tone: toneNeutral,
			Detail: fmt.Sprintf("%d closed, %d filtered, %d %s", u.Closed, u.Filtered, u.OpenFiltered, StateOpenFiltered)})
	}
	list = append(list, htmlFigure{Value: c.identified, Label: plural(c.identified, "service identified", "services identified"), Tone: toneNeutral,
		Detail: fmt.Sprintf("%d with a version, %d not identified", c.versioned, c.unidentified)})
	if c.vulnerabilities > 0 || c.ruledOut > 0 {
		list = append(list,
			htmlFigure{Value: c.vulnerabilities, Label: plural(c.vulnerabilities, "vulnerability matched", "vulnerabilities matched"),
				Tone: toneWarn, Detail: vulnerabilitiesDetail(c)},
			htmlFigure{Value: c.exploited, Label: "known to be exploited", Tone: exploitedTone(c.exploited),
				Detail: ruledOutDetail(c.ruledOut)})
	}
	return list
}

// notOpenText says how the ports of a transport that were not open ended:
// closed and filtered always, the other states when any port is in them.
func notOpenText(c PortCounts) string {
	text := fmt.Sprintf("%d closed, %d filtered", c.Closed, c.Filtered)
	if c.Unfiltered > 0 {
		text += fmt.Sprintf(", %d %s", c.Unfiltered, StateUnfiltered)
	}
	if c.OpenFiltered > 0 {
		text += fmt.Sprintf(", %d %s", c.OpenFiltered, StateOpenFiltered)
	}
	return text
}

// vulnerabilitiesDetail says, under the count of vulnerabilities matched,
// what the readable report's closing line says of them: how many may apply
// to the services found and how many are client-side or need a module,
// when any is scoped, and how many no test confirmed.
func vulnerabilitiesDetail(c tally) string {
	unconfirmed := fmt.Sprintf("%d not confirmed by a test", c.unconfirmed)
	if c.scoped == 0 {
		return unconfirmed
	}
	return fmt.Sprintf("%d may apply to the services found; %d client-side or needing a module; %s",
		c.vulnerabilities-c.scoped, c.scoped, unconfirmed)
}

// downDetail says what the count of hosts that are down leaves unsaid: how
// many addresses the report does not describe at all, when it was built
// without an entry for each.
func downDetail(tally hostTally) string {
	if rest := tally.scanned - tally.listed; rest > 0 {
		return fmt.Sprintf("%d more not described: nothing is known of them", rest)
	}
	return "did not answer"
}

// exploitedTone is the tone of the count of matches known to be exploited:
// an alert when there is one, and plain when there is none.
func exploitedTone(exploited int) string {
	if exploited > 0 {
		return toneAlert
	}
	return toneNeutral
}

// ruledOutDetail says, under the count of matches known to be exploited,
// how many such records the scan ruled out. They are matches of no port.
func ruledOutDetail(ruledOut int) string {
	if ruledOut == 0 {
		return "among the matches"
	}
	return fmt.Sprintf("among the matches; %d more %s", ruledOut, ruledOutCountWords)
}

// joinList joins the items of a list for one cell of a table.
func joinList(items []string) string {
	return strings.Join(items, ", ")
}
