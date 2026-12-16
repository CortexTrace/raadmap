package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"slices"
	"strings"
	"testing"
)

// These tests hold every format to one rule: a record known to be exploited
// that the scan ruled out is never absent, is listed apart from the matches
// with its condition and what ruled it out, and is counted with no match.

// Words the ruled-out fixtures carry, so that each test can look for them.
const (
	ruledOutCondition = "applies only on Windows"
	ruledOutEvidence  = "port 22 of this address states Debian"
)

// ruledOutEntry is one invented record that a scan ruled out.
func ruledOutEntry(id string, score float64) RuledOut {
	return RuledOut{ID: id, Severity: "high", Score: score, KnownExploited: true, Likelihood: 0.5, Published: "2099-08-09",
		Summary: "Invented example: a fault on one operating system.", Condition: ruledOutCondition, RuledOutBy: ruledOutEvidence}
}

// ruledOutPort is a port with two matches, one of them known to be
// exploited, and two records ruled out, held out of order.
func ruledOutPort() Record {
	return Record{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 8080, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Product: "Example Server", Version: "7.0.70", Reason: ReasonConnected,
		Vulnerabilities: []Vulnerability{
			{ID: "CVE-2099-5001", Severity: "critical", Score: 9.8, KnownExploited: true, Match: MatchVersion},
			{ID: "CVE-2099-5002", Severity: "medium", Score: 5.0, Match: MatchVersion},
		},
		VulnerabilitiesMatched: 2,
		RuledOut:               []RuledOut{ruledOutEntry("CVE-2099-5004", 7.0), ruledOutEntry("CVE-2099-5003", 8.1)},
		RuledOutKnownExploited: 2,
	}
}

// ruledOutOnlyPort is a port nothing matched, with one record ruled out.
func ruledOutOnlyPort() Record {
	return Record{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 6379, Protocol: ProtocolTCP, State: StateOpen, Service: "redis",
		Product: "Example Store", Version: "7.4.11", Reason: ReasonConnected,
		RuledOut: []RuledOut{ruledOutEntry("CVE-2099-5005", 10)},
	}
}

// ruledOutReport is a scan of one address with the two ports above.
func ruledOutReport() Report {
	return Report{
		Version: "test", Started: fixtureStarted, Finished: fixtureFinished,
		Records: []Record{ruledOutPort(), ruledOutOnlyPort()},
		Stats:   Stats{Hosts: 1, Ports: 2, Open: 2, HostDetails: []Host{{IP: "127.0.0.1", Up: true, Open: 2}}},
	}
}

// TestTextListsRuledOutApartFromTheMatches checks the readable report: the
// heading counts the records ruled out after the matches and apart from
// them, the entries follow the matches directly, under the line that says
// what they are and before the line about version matches that closes the
// section, the highest score first, each with its condition and what ruled
// it out and with no words about a match, and the totals keep them out of
// the number matched and the number known to be exploited.
func TestTextListsRuledOutApartFromTheMatches(t *testing.T) {
	text := textOf(t, ruledOutReport(), TextOptions{})
	wantWrapped(t, text,
		"Vulnerabilities (2 may apply; 2 ruled out, known to be exploited)",
		RuledOutHeading,
		"CVE-2099-5003 high 8.1 KNOWN EXPLOITED likelihood 50.0% Condition: "+ruledOutCondition+"; ruled out because "+ruledOutEvidence+".",
		"CVE-2099-5004 high 7.0 KNOWN EXPLOITED likelihood 50.0% Condition: "+ruledOutCondition+"; ruled out because "+ruledOutEvidence+".",
		"Vulnerabilities: 2 may apply, 1 known to be exploited; 2 not confirmed by a test; 3 ruled out, known to be exploited.",
	)
	_, port, found := strings.Cut(text, "8080/tcp")
	if !found {
		t.Fatalf("the report has no row for port 8080:\n%s", text)
	}
	wantInOrder(t, port, "CVE-2099-5001", "CVE-2099-5002", "Ruled out:", "CVE-2099-5003", "CVE-2099-5004", "A version match is a lead")
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "CVE-2099-5003") && strings.Contains(line, "match") {
			t.Errorf("the line of a record that was ruled out speaks of a match: %q", line)
		}
	}
}

// wantInOrder fails unless each mark is in text after the one before it.
func wantInOrder(t *testing.T, text string, marks ...string) {
	t.Helper()
	last := -1
	for _, mark := range marks {
		at := strings.Index(text, mark)
		if at <= last {
			t.Fatalf("%q is not after what must come before it; want the order %v:\n%s", mark, marks, text)
		}
		last = at
	}
}

// TestTextListsRuledOutDirectlyUnderAShortenedList checks where the records
// ruled out stand when the list of matches is cut: after the line that says
// what the cut left out, which belongs to the matches, and before the line
// about version matches.
func TestTextListsRuledOutDirectlyUnderAShortenedList(t *testing.T) {
	text := textOf(t, ruledOutReport(), TextOptions{MaxVulnerabilities: 1})
	_, port, found := strings.Cut(text, "8080/tcp")
	if !found {
		t.Fatalf("the report has no row for port 8080:\n%s", text)
	}
	wantInOrder(t, port, "and 1 more", "Ruled out:", "CVE-2099-5003", "CVE-2099-5004", "A version match is a lead")
}

// TestTextListsRuledOutOnAPortNothingMatched checks that a port with no
// match still gets its heading and the record that was ruled out.
func TestTextListsRuledOutOnAPortNothingMatched(t *testing.T) {
	text := textOf(t, Report{Records: []Record{ruledOutOnlyPort()}}, TextOptions{})
	wantWrapped(t, text,
		"Vulnerabilities (0 may apply; 1 ruled out, known to be exploited)",
		"CVE-2099-5005 high 10.0 KNOWN EXPLOITED",
		"Vulnerabilities: 0 may apply, 0 known to be exploited; 0 not confirmed by a test; 1 ruled out, known to be exploited.",
	)
	if strings.Contains(text, "A version match is a lead") {
		t.Errorf("a port with no match explains version matches:\n%s", text)
	}
}

// TestNoTextLimitShortensTheRuledOutList checks that the limit on the
// vulnerabilities shown under a port, at every level of detail that lists
// them, leaves every record that was ruled out in the report.
func TestNoTextLimitShortensTheRuledOutList(t *testing.T) {
	r := ruledOutReport()
	port := &r.Records[0]
	var want []string
	for i := range 30 {
		id := "CVE-2099-6" + strings.Repeat("0", 2-len(itoa(i))) + itoa(i)
		port.RuledOut = append(port.RuledOut, ruledOutEntry(id, 6.0))
		want = append(want, id)
	}
	port.RuledOutKnownExploited = len(port.RuledOut)
	for _, options := range []TextOptions{{}, {MaxVulnerabilities: 1}, {Detail: DetailFull}} {
		text := textOf(t, r, options)
		for _, id := range want {
			if !strings.Contains(text, id) {
				t.Errorf("with %+v the report leaves out %s, a record known to be exploited that was ruled out", options, id)
			}
		}
		wantWrapped(t, text, "32 ruled out, known to be exploited)")
	}
}

// itoa writes a small number in decimal.
func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

// TestJSONLinesCarryRuledOutApartFromTheMatches checks the JSON lines: the
// records ruled out are under their own key, in reporting order, each with
// its condition and what ruled it out and with no match or confirmed key;
// their count is its own key and equals their number even when the record
// did not set it; and the list of matches and its counts do not hold them.
func TestJSONLinesCarryRuledOutApartFromTheMatches(t *testing.T) {
	r := ruledOutReport()
	r.Records[0].RuledOutKnownExploited = 0 // a record the matcher did not fill
	var port struct {
		Vulnerabilities        []Vulnerability
		VulnerabilitiesMatched int              `json:"vulnerabilities_matched"`
		RuledOut               []map[string]any `json:"ruled_out"`
		RuledOutKnownExploited int              `json:"ruled_out_known_exploited"`
	}
	first, _, _ := strings.Cut(string(render(t, FormatJSONLines, r)), "\n")
	if err := json.Unmarshal([]byte(first), &port); err != nil {
		t.Fatal(err)
	}
	if got := idsOf(port.Vulnerabilities); !slices.Equal(got, []string{"CVE-2099-5001", "CVE-2099-5002"}) || port.VulnerabilitiesMatched != 2 {
		t.Errorf("matches = %v, counted %d; the records ruled out must be in neither", got, port.VulnerabilitiesMatched)
	}
	if port.RuledOutKnownExploited != 2 || len(port.RuledOut) != 2 {
		t.Fatalf("ruled_out_known_exploited = %d for %d entries, want 2 and 2", port.RuledOutKnownExploited, len(port.RuledOut))
	}
	wantKeys := []string{"condition", "id", "known_exploited", "likelihood", "published", "ruled_out_by", "score", "severity", "summary"}
	for i, wantID := range []string{"CVE-2099-5003", "CVE-2099-5004"} {
		entry := port.RuledOut[i]
		if entry["id"] != wantID || entry["condition"] != ruledOutCondition || entry["ruled_out_by"] != ruledOutEvidence || entry["known_exploited"] != true {
			t.Errorf("ruled_out[%d] = %v, want %s with its condition and what ruled it out", i, entry, wantID)
		}
		var keys []string
		for key := range entry {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, wantKeys) {
			t.Errorf("ruled_out[%d] has the keys %v, want %v: it is not a match", i, keys, wantKeys)
		}
	}
	if strings.Contains(first, "CVE-2099-5005") || !strings.Contains(string(render(t, FormatJSONLines, r)), `"ruled_out":[{"id":"CVE-2099-5005"`) {
		t.Error("the port nothing matched must carry its own record that was ruled out, and only that port")
	}
}

// TestXMLCarriesRuledOutApartFromTheMatches checks the XML: one element for
// each record ruled out, after the matches and in reporting order, with the
// condition and what ruled it out; its own count on the port; and no match
// or confirmed attribute, since it is not a match.
func TestXMLCarriesRuledOutApartFromTheMatches(t *testing.T) {
	out := render(t, FormatXML, ruledOutReport())
	var doc fullRun
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	ports := doc.Hosts[0].Ports
	first, second := ports[1].Detail, ports[0].Detail // by port number: 6379, then 8080
	if len(first.Vulnerabilities) != 2 || first.VulnerabilitiesMatched != 2 {
		t.Errorf("port 8080 lists %d matches and counts %d; the records ruled out must be in neither", len(first.Vulnerabilities), first.VulnerabilitiesMatched)
	}
	if first.RuledOutKnownExploited != 2 || len(first.RuledOut) != 2 {
		t.Fatalf("port 8080 has ruled_out_known_exploited=%d and %d raad:ruled_out elements, want 2 and 2", first.RuledOutKnownExploited, len(first.RuledOut))
	}
	for i, wantID := range []string{"CVE-2099-5003", "CVE-2099-5004"} {
		got := first.RuledOut[i]
		if got.ID != wantID || got.Condition != ruledOutCondition || got.RuledOutBy != ruledOutEvidence || !got.KnownExploited {
			t.Errorf("raad:ruled_out %d = %+v, want %s with its condition and what ruled it out", i, got, wantID)
		}
	}
	if second.RuledOutKnownExploited != 1 || len(second.RuledOut) != 1 || second.RuledOut[0].ID != "CVE-2099-5005" {
		t.Errorf("port 6379, which nothing matched, carries %+v, want its one record ruled out", second.RuledOut)
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		if !bytes.Contains(line, []byte("<raad:ruled_out ")) {
			continue
		}
		if bytes.Contains(line, []byte(" match=")) || bytes.Contains(line, []byte(" confirmed=")) {
			t.Errorf("a raad:ruled_out element says how it was matched: %s", line)
		}
	}
	if matches, ruledOut := bytes.Index(out, []byte(`<raad:vulnerability id="CVE-2099-5002"`)), bytes.Index(out, []byte(`<raad:ruled_out id="CVE-2099-5003"`)); matches < 0 || ruledOut < matches {
		t.Error("the raad:ruled_out elements must follow the port's raad:vulnerability elements")
	}
}

// TestGrepFormCarriesNoRuledOut checks the line form, which
// carries no vulnerabilities at all and so no record ruled out either.
func TestGrepFormCarriesNoRuledOut(t *testing.T) {
	if out := render(t, FormatGrep, ruledOutReport()); bytes.Contains(out, []byte("CVE-")) {
		t.Errorf("the line form names a vulnerability:\n%s", out)
	}
}

// TestSortedRuledOutUsesTheReportingOrder checks the order of the list: the
// highest score, then as MoreUrgent decides, and that the list given is not
// changed.
func TestSortedRuledOutUsesTheReportingOrder(t *testing.T) {
	list := []RuledOut{ruledOutEntry("CVE-2099-5008", 5), ruledOutEntry("CVE-2099-5007", 9), ruledOutEntry("CVE-2099-5006", 5)}
	sorted := SortedRuledOut(list)
	var ids []string
	for _, r := range sorted {
		ids = append(ids, r.ID)
	}
	if want := []string{"CVE-2099-5007", "CVE-2099-5006", "CVE-2099-5008"}; !slices.Equal(ids, want) {
		t.Errorf("sorted = %v, want %v", ids, want)
	}
	if list[0].ID != "CVE-2099-5008" {
		t.Error("SortedRuledOut changed the list it was given")
	}
}
