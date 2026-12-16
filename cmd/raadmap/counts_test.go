package main

import (
	"encoding/xml"
	"regexp"
	"strconv"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
)

// This file checks that a scan gives the same counts in every format. The
// readable report says in its closing notes how many records were left out
// under a condition the scan left open and how many it ruled out. The JSON
// lines carry both for each port and the XML for each port and for the
// scan. All of them must be one set of figures.

// notMatchedCounts is one format's count of the records that matched
// nothing, over a whole scan.
type notMatchedCounts struct {
	// leftOut is how many were left out under an open condition.
	leftOut int
	// ruledOut is how many were ruled out, and ruledOutExploited how many
	// of those are known to be exploited.
	ruledOut, ruledOutExploited int
}

// The closing notes of the readable report that give the counts, read from
// the report with its line breaks taken out (flat).
var (
	leftOutPrinted  = regexp.MustCompile(`Note: The report leaves out (\d+) record\(s\): `)
	ruledOutPrinted = regexp.MustCompile(`Note: The scan ruled out (\d+) record\(s\): .*?; (\d+) of them known to be exploited`)
)

// number reads a count a pattern captured.
func number(t *testing.T, text string) int {
	t.Helper()
	n, err := strconv.Atoi(text)
	if err != nil {
		t.Fatalf("%q is not a count: %v", text, err)
	}
	return n
}

// countsInNotes reads the counts off the readable report's closing notes.
func countsInNotes(t *testing.T, text string) notMatchedCounts {
	t.Helper()
	report := flat(text)
	left := leftOutPrinted.FindStringSubmatch(report)
	ruled := ruledOutPrinted.FindStringSubmatch(report)
	if left == nil || ruled == nil {
		t.Fatalf("the report lacks the note of the records left out or of those ruled out:\n%s", text)
	}
	return notMatchedCounts{leftOut: number(t, left[1]), ruledOut: number(t, ruled[1]), ruledOutExploited: number(t, ruled[2])}
}

// countsInLines adds up the counts over the port lines of the JSON lines.
func countsInLines(t *testing.T, lines string) notMatchedCounts {
	t.Helper()
	var total notMatchedCounts
	for _, port := range portRecords(t, lines) {
		// A count that is zero is left off the line and reads as nil.
		left, _ := port["conditional"].(float64)
		ruled, _ := port["ruled_out_total"].(float64)
		exploited, _ := port["ruled_out_known_exploited"].(float64)
		total.leftOut += int(left)
		total.ruledOut += int(ruled)
		total.ruledOutExploited += int(exploited)
	}
	return total
}

// xmlCounts is the three counts as attributes of one XML element.
type xmlCounts struct {
	Conditional            int `xml:"conditional,attr"`
	RuledOutTotal          int `xml:"ruled_out_total,attr"`
	RuledOutKnownExploited int `xml:"ruled_out_known_exploited,attr"`
}

// counts returns the attributes as a notMatchedCounts.
func (c xmlCounts) counts() notMatchedCounts {
	return notMatchedCounts{leftOut: c.Conditional, ruledOut: c.RuledOutTotal, ruledOutExploited: c.RuledOutKnownExploited}
}

// countsInDocument reads the counts off the XML twice: added up over its
// ports, and as the totals under runstats give them.
func countsInDocument(t *testing.T, document string) (overPorts, totals notMatchedCounts) {
	t.Helper()
	var doc struct {
		Ports  []xmlCounts `xml:"host>ports>port>portdetail"`
		Totals xmlCounts   `xml:"runstats>totals"`
	}
	if err := xml.Unmarshal([]byte(document), &doc); err != nil {
		t.Fatalf("the XML does not parse: %v", err)
	}
	for _, port := range doc.Ports {
		overPorts.leftOut += port.Conditional
		overPorts.ruledOut += port.RuledOutTotal
		overPorts.ruledOutExploited += port.RuledOutKnownExploited
	}
	return overPorts, doc.Totals.counts()
}

// TestEveryFormatCountsTheSameRecordsNotMatched scans two ports of one
// address. An SSH server states Debian; a key-value store states nothing.
// Records of both are left out (published for Alpine, or with no release
// named, and not known to be exploited) and ruled out (published for
// Windows), one of the latter known to be exploited. The closing notes, the
// JSON lines and the XML must give the same three counts, and the counts
// must be the ones the records make.
func TestEveryFormatCountsTheSameRecordsNotMatched(t *testing.T) {
	localIndexOf(t, map[cpe.ID][]madeUp{
		productOpenSSH: {
			{id: "CVE-2099-78001", score: 9.9, description: "sshd in the suite reads a wrong file with one C library.", onlyOn: "alpinelinux:alpine_linux"},
			{id: "CVE-2099-78002", score: 9.0, description: "sshd in the suite is packaged with a weak default.", noRelease: true},
			{id: "CVE-2099-78003", score: 7.0, description: "sshd in the suite accepts a crafted path on one system.", exploited: true, onlyOn: "microsoft:windows"},
			{id: "CVE-2099-78004", score: 6.0, description: "sshd in the suite follows a link on one system.", onlyOn: "microsoft:windows"},
			{id: "CVE-2099-78005", score: 5.0, description: "sshd in the suite mishandles a limit on sign-in attempts."},
		},
		productRedis: {
			{id: "CVE-2099-78006", score: 8.0, description: "The store is packaged with a weak default.", noRelease: true},
			{id: "CVE-2099-78007", score: 4.0, description: "The store reads a wrong path on one system.", onlyOn: "microsoft:windows"},
		},
	})
	sshPort := greeter(t, "SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n")
	storePort := keyValueServer(t, storeVersion)
	text, lines, document := scanOutputs(t, sshPort+","+storePort)

	want := notMatchedCounts{leftOut: 3, ruledOut: 3, ruledOutExploited: 1}
	overPorts, totals := countsInDocument(t, document)
	for format, got := range map[string]notMatchedCounts{
		"the closing notes of the readable report": countsInNotes(t, text),
		"the JSON lines, added up over the ports":  countsInLines(t, lines),
		"the XML, added up over the ports":         overPorts,
		"the XML's totals under runstats":          totals,
	} {
		if got != want {
			t.Errorf("%s count %d left out, %d ruled out and %d of those known to be exploited; want %d, %d and %d",
				format, got.leftOut, got.ruledOut, got.ruledOutExploited, want.leftOut, want.ruledOut, want.ruledOutExploited)
		}
	}

	// Port by port, as "vuln lookup -json" names the counts.
	ssh, store := portOf(t, lines, sshPort), portOf(t, lines, storePort)
	if ssh["conditional"] != float64(2) || ssh["ruled_out_total"] != float64(2) || ssh["ruled_out_known_exploited"] != float64(1) {
		t.Errorf("the SSH server's line counts %v left out, %v ruled out, %v of those known to be exploited; want 2, 2 and 1",
			ssh["conditional"], ssh["ruled_out_total"], ssh["ruled_out_known_exploited"])
	}
	_, storeListsAny := store["ruled_out_known_exploited"]
	if store["conditional"] != float64(1) || store["ruled_out_total"] != float64(1) || storeListsAny {
		t.Errorf("the store's line counts %v left out and %v ruled out, want 1 and 1, with none known to be exploited: %v",
			store["conditional"], store["ruled_out_total"], store)
	}
}
