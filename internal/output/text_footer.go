package output

import (
	"fmt"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/colour"
)

// This file writes the lines that close the text report: the totals of the
// scan, what was identified, and how long it took.

// tally counts what the footer reports about the listed ports.
type tally struct {
	// open is how many listed ports are open.
	open int
	// identified and versioned count the open ports a specific fingerprint
	// matched, and those of them with a version.
	identified int
	versioned  int
	// unidentified counts the open ports nothing specific matched.
	unidentified int
	// vulnerabilities counts every vulnerability that matched, listed or
	// not; scoped those whose description places them in client programs
	// or an optional module, not in the service; exploited those known to
	// be exploited, which are always listed; unconfirmed those no test
	// confirmed, which is every match that is not listed and each listed
	// one not marked as confirmed.
	vulnerabilities int
	scoped          int
	exploited       int
	unconfirmed     int
	// ruledOut counts the records known to be exploited that the scan
	// ruled out. They are matches of no port, so none of the four counts
	// above holds them.
	ruledOut int
}

// count builds the tally for a report's records. Services are identified
// over TCP and UDP alone, so the records of SCTP ports and IP protocols are
// left out of it.
func count(records []Record) tally {
	var c tally
	for _, rec := range records {
		if !identifiable(rec) {
			continue
		}
		if rec.State == StateOpen {
			c.open++
			switch {
			case unidentified(rec):
				c.unidentified++
			default:
				c.identified++
				if rec.Version != "" {
					c.versioned++
				}
			}
		}
		matched, scoped := rec.vulnerabilityTotals()
		c.vulnerabilities += matched
		c.scoped += scoped
		c.exploited += CountKnownExploited(rec.Vulnerabilities)
		c.unconfirmed += matched - countConfirmed(rec.Vulnerabilities)
		c.ruledOut += rec.ruledOutCount()
	}
	return c
}

// countConfirmed counts the vulnerabilities a test confirmed.
func countConfirmed(list []Vulnerability) int {
	confirmed := 0
	for _, v := range list {
		if v.Confirmed {
			confirmed++
		}
	}
	return confirmed
}

// totalCount words the scan's count of vulnerabilities for the closing
// lines: "3 may apply" when none is scoped, and otherwise the number matched
// with its split in brackets.
func totalCount(matched, scoped int) string {
	if scoped == 0 {
		return applyCount(matched, scoped, "")
	}
	return fmt.Sprintf("%d matched (%d may apply to the services found; %d client-side or needing a module)",
		matched, matched-scoped, scoped)
}

// portTotals says how many ports were tried on each address and how they
// ended, for example "100 ports each: 3 open, 97 closed, 0 filtered". A run
// that tried none, because it only looked for the hosts that answer, says
// so instead of counting noughts. A run that tried UDP or SCTP ports, or IP
// protocols, names each transport: "2 TCP ports each: ...; 100 UDP ports
// each: ...".
func (t *textReport) portTotals(tally hostTally) string {
	s := t.report.Stats
	others := s.UDPPorts+s.SCTPPorts+s.Protocols > 0 || s.UDP.total()+s.SCTP.total()+s.ProtocolCounts.total() > 0
	if others {
		return t.transportTotals(tally)
	}
	if s.Ports == 0 && t.tcpCounts().total() == 0 && len(t.report.Records) == 0 {
		return "no port scanned"
	}
	return fmt.Sprintf("%d %s each: %s", s.Ports, plural(s.Ports, "port", "ports"), outcomes(t.tcpCounts(), tally.untested))
}

// tcpCounts are the scan's TCP totals as counts.
func (t *textReport) tcpCounts() PortCounts {
	s := t.report.Stats
	return PortCounts{Open: s.Open, Closed: s.Closed, Filtered: s.Filtered, OpenFiltered: s.OpenFiltered, Unfiltered: s.Unfiltered}
}

// outcomes counts how the ports of one transport ended: open, closed and
// filtered always, and the states only some scans give when any port is in
// them, then the ports not tested.
func outcomes(c PortCounts, untested int) string {
	text := fmt.Sprintf("%d open, %d closed, %d filtered", c.Open, c.Closed, c.Filtered)
	if c.Unfiltered > 0 {
		text += fmt.Sprintf(", %d %s", c.Unfiltered, StateUnfiltered)
	}
	if c.OpenFiltered > 0 {
		text += fmt.Sprintf(", %d %s", c.OpenFiltered, StateOpenFiltered)
	}
	if untested > 0 {
		text += fmt.Sprintf(", %d not tested", untested)
	}
	return text
}

// transportTotals is portTotals for a run that tried more than TCP ports:
// each transport it tried, named. The UDP counts always say how many ports
// were open|filtered, since every silent UDP port is.
func (t *textReport) transportTotals(tally hostTally) string {
	s := t.report.Stats
	var parts []string
	if s.Ports > 0 || t.tcpCounts().total() > 0 {
		parts = append(parts, fmt.Sprintf("%d TCP %s each: %s", s.Ports, plural(s.Ports, "port", "ports"), outcomes(t.tcpCounts(), tally.untested)))
	}
	if s.UDPPorts > 0 || s.UDP.total() > 0 {
		udp := fmt.Sprintf("%d open, %d closed, %d filtered, %d %s", s.UDP.Open, s.UDP.Closed, s.UDP.Filtered, s.UDP.OpenFiltered, StateOpenFiltered)
		if tally.untestedUDP > 0 {
			udp += fmt.Sprintf(", %d not tested", tally.untestedUDP)
		}
		parts = append(parts, fmt.Sprintf("%d UDP %s each: %s", s.UDPPorts, plural(s.UDPPorts, "port", "ports"), udp))
	}
	if s.SCTPPorts > 0 || s.SCTP.total() > 0 {
		parts = append(parts, fmt.Sprintf("%d SCTP %s each: %s", s.SCTPPorts, plural(s.SCTPPorts, "port", "ports"), outcomes(s.SCTP, tally.untestedSCTP)))
	}
	if s.Protocols > 0 || s.ProtocolCounts.total() > 0 {
		parts = append(parts, fmt.Sprintf("%d IP %s each: %s", s.Protocols, plural(s.Protocols, "protocol", "protocols"), outcomes(s.ProtocolCounts, tally.untestedIP)))
	}
	return strings.Join(parts, "; ")
}

// footer writes the totals of the scan, its closing notes and how long it
// took. unlisted is how many addresses that did not answer were given no
// heading of their own.
func (t *textReport) footer(hosts []hostReport, unlisted int) {
	tally := countHosts(t.report, hosts)
	t.blank()
	if unlisted > 0 {
		t.opened(0, colour.Label, "Not listed:", fmt.Sprintf("Not listed: %d %s that did not answer; the JSON lines and XML reports list every one.",
			unlisted, plural(unlisted, "address", "addresses")))
	}
	t.summary(colour.Summary, programName+" done: ", fmt.Sprintf("%d %s scanned (%s), %s.",
		tally.scanned, plural(tally.scanned, "address", "addresses"), tally.answered(), t.portTotals(tally)))
	c := count(t.report.Records)
	if c.open > 0 {
		t.summary(colour.Summary, "Services: ", fmt.Sprintf("%d open %s listed; %d identified, %d of them with a version; %d not identified.",
			c.open, plural(c.open, "port", "ports"), c.identified, c.versioned, c.unidentified))
	}
	if c.vulnerabilities > 0 || c.ruledOut > 0 {
		t.summary(colour.Summary, "Vulnerabilities: ", withRuledOut(fmt.Sprintf("%s, %d known to be exploited; %d not confirmed by a test",
			totalCount(c.vulnerabilities, c.scoped), c.exploited, c.unconfirmed), c.ruledOut)+".")
	}
	for _, note := range t.report.ClosingNotes() {
		t.hangingIn(0, colour.Note, NoteLabel, note)
	}
	if !t.report.Finished.IsZero() {
		t.labelled(0, "Finished: ", t.report.Finished.Format(textTimeLayout))
	}
	if took := elapsed(t.report); took > 0 {
		t.labelled(0, "Elapsed: ", took.Round(time.Millisecond).String())
	}
}
