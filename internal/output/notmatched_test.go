package output

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"
)

// These tests hold the JSON lines and the XML to carrying the two counts of
// records that matched nothing: those left out under a condition the scan
// left open, and those the scan ruled out. The readable report gives both
// in its closing notes, and a reader of the other formats must be able to
// find the same figures.

// The counts the fixture ports below carry.
const (
	// webConditional and storeConditional are how many records were left
	// out for each port.
	webConditional, storeConditional = 3, 1
	// webRuledOut is how many records were ruled out for the web port in
	// all; two of them are known to be exploited and listed. The store's
	// port lists one and does not say how many were ruled out.
	webRuledOut = 5
)

// notMatchedReport is the scan of ruledOutReport with its counts filled in
// for the first port, as the matcher fills them, and left for the second
// to be worked out from what it lists.
func notMatchedReport() Report {
	r := ruledOutReport()
	r.Records[0].Conditional = webConditional
	r.Records[0].RuledOutTotal = webRuledOut
	r.Records[1].Conditional = storeConditional
	return r
}

// portCounts is the counts of one port as a format carries them.
type portCounts struct {
	// Conditional, RuledOutTotal and RuledOutKnownExploited are the
	// Record fields of those names.
	Conditional            int `json:"conditional" xml:"conditional,attr"`
	RuledOutTotal          int `json:"ruled_out_total" xml:"ruled_out_total,attr"`
	RuledOutKnownExploited int `json:"ruled_out_known_exploited" xml:"ruled_out_known_exploited,attr"`
}

// The counts each port of notMatchedReport must carry, and their sums. The
// store's port lists one record ruled out, so one is its total too.
var (
	wantWebCounts   = portCounts{Conditional: webConditional, RuledOutTotal: webRuledOut, RuledOutKnownExploited: 2}
	wantStoreCounts = portCounts{Conditional: storeConditional, RuledOutTotal: 1, RuledOutKnownExploited: 1}
	wantScanCounts  = portCounts{Conditional: webConditional + storeConditional, RuledOutTotal: webRuledOut + 1, RuledOutKnownExploited: 3}
)

// TestJSONLinesCountTheRecordsNotMatched checks the JSON lines: each port's
// line carries how many records were left out and how many were ruled out,
// under the names "vuln lookup -json" uses, and the number ruled out is
// never smaller than the entries listed.
func TestJSONLinesCountTheRecordsNotMatched(t *testing.T) {
	lines := strings.Split(string(render(t, FormatJSONLines, notMatchedReport())), "\n")
	for i, want := range []portCounts{wantWebCounts, wantStoreCounts} {
		var got portCounts
		if err := json.Unmarshal([]byte(lines[i]), &got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("line %d counts %+v, want %+v:\n%s", i, got, want, lines[i])
		}
	}
	wantLines(t, lines[0], `"vulnerabilities_matched":2,"conditional":3,"ruled_out":[`, `],"ruled_out_total":5,"ruled_out_known_exploited":2}`)
}

// TestXMLCountsTheRecordsNotMatched checks the XML: each port carries the
// same two counts as its JSON line, and the totals under runstats carry
// their sums over the scan, with the number of those ruled out that are
// known to be exploited.
func TestXMLCountsTheRecordsNotMatched(t *testing.T) {
	var doc struct {
		Ports []struct {
			PortID int        `xml:"portid,attr"`
			Detail portCounts `xml:"portdetail"`
		} `xml:"host>ports>port"`
		Totals portCounts `xml:"runstats>totals"`
	}
	out := render(t, FormatXML, notMatchedReport())
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	// By port number: the store on 6379, then the web server on 8080.
	if len(doc.Ports) != 2 || doc.Ports[0].Detail != wantStoreCounts || doc.Ports[1].Detail != wantWebCounts {
		t.Errorf("the ports count %+v, want %+v and %+v", doc.Ports, wantStoreCounts, wantWebCounts)
	}
	if doc.Totals != wantScanCounts {
		t.Errorf("raad:totals counts %+v, want the sums over the ports, %+v", doc.Totals, wantScanCounts)
	}
	wantLines(t, string(out), `filtered="0" conditional="4" ruled_out_total="6" ruled_out_known_exploited="3"></raad:totals>`)
}

// TestAScanWithNothingLeftOutCarriesNoCount checks that a scan no record
// was left out of or ruled out for writes none of the counts, on its ports
// or in its totals: the lines and the document of such a scan are as they
// always were.
func TestAScanWithNothingLeftOutCarriesNoCount(t *testing.T) {
	report := reportOf(scopedRecord())
	for _, format := range []string{FormatJSONLines, FormatXML} {
		out := string(render(t, format, report))
		for _, name := range []string{"conditional", "ruled_out_total", "ruled_out_known_exploited"} {
			if strings.Contains(out, name) {
				t.Errorf("the %s output of a scan with nothing left out or ruled out carries %q:\n%s", format, name, out)
			}
		}
	}
}
