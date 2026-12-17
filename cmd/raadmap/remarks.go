package main

import (
	"fmt"
	"strings"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/output"
)

// remarkFacts are what the closing remarks need besides the report.
type remarkFacts struct {
	plan *cli.Plan
	// localFailures counts ports left untested because this machine ran
	// short of sockets or local ports, and localRetries the attempts made
	// again, after a wait, for the same reason.
	localFailures int64
	localRetries  int64
	// downWithoutTable counts the hosts that gave no answer to host
	// discovery and were looked for by a sweep that could not read the
	// neighbour table (scan.Scanner.DownWithoutTable).
	downWithoutTable int64
	// stopped reports that the scan was interrupted.
	stopped bool
}

// remarks prints, on standard error after the results, what the results do
// not say for themselves: which hosts were left unscanned because host
// discovery got no answer, and anything that makes the results less than
// complete. The readable report describes every host and port; nothing of
// it is repeated here. When that report is not on standard output, its
// closing notes are printed here as well so they are not lost. The caveats
// of the report are not among those: each was printed on standard error as
// a note the moment it arose (screen.localNotef), and is not said twice.
//
// The remarks are printed together, each a line of the screen like any
// other, so each is made safe for a terminal on the way (screen.write).
func (s *screen) remarks(report output.Report, facts remarkFacts) {
	if s.quiet {
		return
	}
	var lines []string
	if !reportOnStdout(facts.plan.Outputs) {
		for _, note := range report.Notes {
			lines = append(lines, s.noteLines(note)...)
		}
	}
	down, untested := unsettled(report.Stats, facts)
	lines = append(lines, downRemark(down, facts)...)
	lines = append(lines, caveatRemarks(untested, facts)...)
	s.write(lines...)
}

// reportOnStdout reports whether the readable report goes to standard
// output, where the person running the scan reads it.
func reportOnStdout(outputs []cli.Output) bool {
	for _, o := range outputs {
		if o.Format == output.FormatText && o.Path == cli.StdoutPath {
			return true
		}
	}
	return false
}

// unsettled counts the hosts that gave no answer to host discovery, and so
// were not scanned, and the ports of the other hosts that the scan never
// settled. A port this machine could not test is reported on its own and
// is not counted again here.
func unsettled(stats output.Stats, facts remarkFacts) (down int, untested int64) {
	discovered := facts.plan.Scan.Discovers(portCount(facts.plan))
	untested = -facts.localFailures
	for _, h := range stats.HostDetails {
		if discovered && !h.Up {
			down++
			continue
		}
		untested += int64(stats.Ports - (h.Open + h.Closed + h.Filtered + h.Unfiltered + h.OpenFiltered))
		for _, kind := range []struct {
			each   int
			counts *output.PortCounts
		}{{stats.UDPPorts, h.UDP}, {stats.SCTPPorts, h.SCTP}, {stats.Protocols, h.Protocols}} {
			if kind.counts != nil {
				untested += int64(kind.each - kind.counts.Total())
			}
		}
	}
	return down, max(untested, 0)
}

// filteredHint says how a host that gave no answer can be scanned all the
// same. It speaks of the ports the sentence before it names, so it follows
// only a remark that names ports (see downRemark).
const filteredHint = "A host that filters those ports can still be scanned with -Pn."

// downRemark says how many hosts gave no answer to host discovery and so
// were not scanned: one line, or none when every host answered or the scan
// was stopped. The report names the hosts.
//
// Where host discovery opened with connections to the discovery ports
// (scan.Config.DiscoveryConnects), and the run went on to scan, the line
// ends with how to scan such a host all the same (filteredHint): a filter
// that drops those ports makes a host look down. A run that named the
// neighbour methods alone made no such connections, so its line names no
// such ports and has no hint. "Those ports" would point at nothing there,
// and -Pn is no remedy either: on an attached network an address that gave
// no answer to address resolution holds no device for -Pn to scan, and
// where the table could not be read the note and the caveat of the report
// say what can have been missed.
func downRemark(down int, facts remarkFacts) []string {
	if down == 0 || facts.stopped {
		return nil
	}
	cfg := facts.plan.Scan
	if facts.plan.Local.Sweep {
		return []string{strings.Join(silentAddresses(down, facts), " ")}
	}
	var sentences []string
	if cfg.Local.Finder == nil {
		sentences = []string{fmt.Sprintf("%d host(s) gave no answer on port(s) %s and %s.", down, joinInts(cfg.DiscoveryPorts), notScanned(facts.plan))}
	} else {
		sentences = noAnswerTo(down, facts)
	}
	if !cfg.DiscoveryOnly && cfg.DiscoveryConnects() {
		sentences = append(sentences, filteredHint)
	}
	return []string{strings.Join(sentences, " ")}
}

// What the closing remark of a local network discovery says of the
// addresses that gave no answer; each takes their number.
const (
	// holdNoDevice is for the addresses whose sweep read the neighbour
	// table: on a network this machine is attached to, an address the
	// table does not hold after it was sent to has no device.
	holdNoDevice = "%d address(es) gave no answer and are taken to hold no device."
	// mayHoldADevice is for the addresses whose sweep could not read the
	// table. It makes no such claim: the table is what shows a device that
	// answers nothing else, in the words of the note and of the caveat.
	mayHoldADevice = "%d address(es) gave no answer while the neighbour table could not be read, " +
		"and may hold a device that answers nothing RaadMap sends."
)

// silentAddresses says, in a local network discovery, what the silence of
// the addresses that gave no answer means. The report counts them; this is
// all there is to add.
//
// Silence means "no device" only for an address whose sweep read the
// neighbour table. An address looked for by a sweep that could not read it
// was judged by its answers alone, so the remark does not take it to be
// empty: those addresses have a sentence of their own, as the hosts of
// such a sweep have in any other run (see noAnswerTo).
func silentAddresses(down int, facts remarkFacts) []string {
	withoutTable := min(int(facts.downWithoutTable), down)
	var sentences []string
	if withTable := down - withoutTable; withTable > 0 {
		sentences = append(sentences, fmt.Sprintf(holdNoDevice, withTable))
	}
	if withoutTable > 0 {
		sentences = append(sentences, fmt.Sprintf(mayHoldADevice, withoutTable))
	}
	return sentences
}

// noAnswerTo says what the hosts that gave no answer gave no answer to, in
// a run that used local network discovery. The neighbour table is named
// only for the hosts whose sweep read it. A host looked for by a sweep that
// could not read the table was judged by its answers alone, so those hosts
// have a sentence of their own, which leaves the table out; a run in which
// every sweep read the table, or none did, has one sentence. So has a run
// whose two sentences would name the same methods, as on a build with no
// reader for the table, which never names it.
func noAnswerTo(down int, facts remarkFacts) []string {
	cfg := facts.plan.Scan
	withTable, answersAlone := cfg.DiscoveryMethods(), cfg.DiscoveryMethodsWithoutTable()
	withoutTable := min(int(facts.downWithoutTable), down)
	if withTable == answersAlone {
		withoutTable = 0
	}
	var sentences []string
	for _, group := range []struct {
		hosts   int
		methods string
	}{
		{down - withoutTable, withTable},
		{withoutTable, answersAlone},
	} {
		if group.hosts > 0 {
			sentences = append(sentences, fmt.Sprintf("%d host(s) gave no answer to %s, and %s.", group.hosts, group.methods, notScanned(facts.plan)))
		}
	}
	return sentences
}

// notScanned finishes the sentence about hosts that gave no answer.
func notScanned(plan *cli.Plan) string {
	if plan.Scan.DiscoveryOnly {
		return "are taken to be down"
	}
	return "were not scanned"
}

// caveatRemarks says what makes the results less than complete, a line for
// each thing.
func caveatRemarks(untested int64, facts remarkFacts) []string {
	var lines []string
	if facts.plan.Excluded > 0 {
		lines = append(lines, fmt.Sprintf("%d address(es) were excluded and never connected to.", facts.plan.Excluded))
	}
	if facts.localRetries > 0 {
		lines = append(lines, fmt.Sprintf("This machine ran short of sockets or local ports: %d connection attempt(s) were made again after a wait. "+
			"That slowed the scan; it did not change what was found.", facts.localRetries))
	}
	if facts.localFailures > 0 {
		lines = append(lines, fmt.Sprintf("%d port(s) could not be tested because this machine ran short of sockets or local ports. "+
			"They are counted in no state; scan them again at a lower rate.", facts.localFailures))
	}
	if untested > 0 {
		reason := "a host's time limit ran out"
		if facts.stopped {
			reason = "the scan was stopped"
		}
		lines = append(lines, fmt.Sprintf("%d port(s) were left untested because %s. They are counted in no state.", untested, reason))
	}
	return lines
}
