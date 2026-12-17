package vuln

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// The records below are invented, like those of scope_test.go.

// What crowdedRecords holds.
const (
	// crowdUnscoped is how many records name no part of the product. They
	// score highest, so on score alone they would fill any list.
	crowdUnscoped = 60
	// crowdScoped is how many records name an optional module and are not
	// known to be exploited.
	crowdScoped = 10
	// crowdKnownExploited is how many records are known to be exploited
	// (see crowdExploited).
	crowdKnownExploited = 3
	// crowdTotal is every record.
	crowdTotal = crowdUnscoped + crowdScoped + crowdKnownExploited
)

// crowdExploited are the records known to be exploited, each scoring lower
// than every other record. Two are scoped: before, they were sorted after
// every unscoped match and both the limit for one port and the readable
// report's shorter list cut them.
var crowdExploited = []string{"CVE-2099-50001", "CVE-2099-50002", "CVE-2099-50003"}

// crowdedRecords is an index of a web server with more matches than any
// limit lists.
func crowdedRecords() map[string]record {
	records := map[string]record{
		"CVE-2099-50001": {Score: 3.0, Exploited: true, Summary: "mod_rewrite in the server maps a crafted URL to a file."},
		"CVE-2099-50002": {Score: 2.0, Exploited: true, Summary: "mod_proxy in the server forwards a request to a chosen host."},
		"CVE-2099-50003": {Score: 1.0, Exploited: true, Summary: "The server maps a crafted path outside the document root."},
	}
	for i := range crowdUnscoped {
		records[fmt.Sprintf("CVE-2099-51%03d", i)] = record{Score: 9.9 - float64(i)/100, Summary: "A flaw was found in the server."}
	}
	for i := range crowdScoped {
		records[fmt.Sprintf("CVE-2099-52%03d", i)] = record{Score: 8.0, Summary: "mod_lua in the server reads past a buffer."}
	}
	return records
}

// builtInIdentifiers loads the product identifier table compiled into the
// binary.
func builtInIdentifiers(t *testing.T) *cpe.Table {
	t.Helper()
	table, err := cpe.Default()
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// rendered writes a report in one format.
func rendered(t *testing.T, format string, report output.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := output.WriteReport(&buf, format, report); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// TestAKnownExploitedScopedMatchSurvivesBothLimits takes the case that once
// lost matches end to end: a port with more matches than the limit of 50,
// where two of the known-exploited matches are scoped and score lowest.
// Every one of them must be in the record, in the JSON lines, in the XML
// and in the readable report's list of 10, and each of the three must say
// that entries were cut.
func TestAKnownExploitedScopedMatchSurvivesBothLimits(t *testing.T) {
	ix := memoryIndex(idHTTPD.String(), crowdedRecords())
	records := []output.Record{{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: output.ProtocolTCP,
		State: output.StateOpen, Service: "http", Product: productHTTPD, Version: "2.4.29"}}
	summary := Annotate(records, builtInIdentifiers(t), ix, AnnotateOptions{Components: builtInComponents(t)})
	rec := records[0]

	if len(rec.Vulnerabilities) != DefaultLimit {
		t.Fatalf("%d listed, want the limit of %d", len(rec.Vulnerabilities), DefaultLimit)
	}
	if got := vulnIDs(rec.Vulnerabilities[:len(crowdExploited)]); strings.Join(got, " ") != strings.Join(crowdExploited, " ") {
		t.Errorf("the list opens with %v, want the known-exploited matches %v", got, crowdExploited)
	}
	if rec.VulnerabilitiesMatched != crowdTotal || rec.VulnerabilitiesScoped != crowdScoped+2 {
		t.Errorf("the record says %d matched and %d scoped, want %d and %d", rec.VulnerabilitiesMatched, rec.VulnerabilitiesScoped, crowdTotal, crowdScoped+2)
	}
	wantSummary := Summary{Identified: 1, Checked: 1, Matched: 1, Vulnerabilities: DefaultLimit, KnownExploited: len(crowdExploited),
		Scoped: 2, Truncated: 1, Omitted: crowdTotal - DefaultLimit, OmittedScoped: crowdScoped}
	if fmt.Sprint(summary) != fmt.Sprint(wantSummary) {
		t.Errorf("summary = %+v, want %+v", summary, wantSummary)
	}

	report := output.Report{Records: records, Stats: output.Stats{Hosts: 1, Ports: 1, Open: 1,
		HostDetails: []output.Host{{IP: "127.0.0.1", Up: true, Open: 1}}}}
	text := rendered(t, output.FormatText, report)
	lines := rendered(t, output.FormatJSONLines, report)
	document := rendered(t, output.FormatXML, report)
	for _, id := range crowdExploited {
		for format, out := range map[string]string{"text report": text, "JSON lines": lines, "XML": document} {
			if !strings.Contains(out, id) {
				t.Errorf("the %s lacks %s, which is known to be exploited", format, id)
			}
		}
	}
	flat := strings.Join(strings.Fields(text), " ")
	for _, want := range []string{
		fmt.Sprintf("Vulnerabilities (%d matched: %d may apply to this service; %d client-side or needing a module)", crowdTotal, crowdUnscoped+1, crowdScoped+2),
		"CVE-2099-50001 - 3.0 KNOWN EXPLOITED version match, not confirmed needs mod_rewrite",
		fmt.Sprintf("and %d more, %d of them client-side or needing a module; none of them is known to be exploited.", crowdTotal-output.DefaultMaxVulnerabilities, crowdScoped),
		fmt.Sprintf("The JSON lines, XML and HTML reports list %d of the %d;", DefaultLimit, crowdTotal),
		fmt.Sprintf("Vulnerabilities: %d matched", crowdTotal),
		fmt.Sprintf("%d known to be exploited", len(crowdExploited)),
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("the text report lacks %q:\n%s", want, text)
		}
	}
	if got := strings.Count(text, "CVE-2099-5"); got != output.DefaultMaxVulnerabilities {
		t.Errorf("the text report lists %d entries, want %d", got, output.DefaultMaxVulnerabilities)
	}
	if want := fmt.Sprintf(`"vulnerabilities_matched":%d,"vulnerabilities_scoped":%d`, crowdTotal, crowdScoped+2); !strings.Contains(lines, want) {
		t.Errorf("the JSON lines lack %s", want)
	}
	if want := fmt.Sprintf(`vulnerabilities_matched="%d" vulnerabilities_scoped="%d"`, crowdTotal, crowdScoped+2); !strings.Contains(document, want) {
		t.Errorf("the XML lacks %s", want)
	}
}

// TestNoLimitCutsAKnownExploitedMatch checks limits smaller than the number
// of known-exploited matches: all of those are returned and nothing else.
func TestNoLimitCutsAKnownExploitedMatch(t *testing.T) {
	ix := memoryIndex(idHTTPD.String(), crowdedRecords())
	for _, limit := range []int{1, 2, 3} {
		result, err := ix.Lookup(Query{CPE: cpeHTTPD, Version: "2.4.29", Components: builtInComponents(t), Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(vulnIDs(result.Vulnerabilities), " "); got != strings.Join(crowdExploited, " ") {
			t.Errorf("limit %d: %s, want the three known-exploited matches and nothing else", limit, got)
		}
		if result.Total != crowdTotal || result.KnownExploited != len(crowdExploited) || result.Scoped != crowdScoped+2 {
			t.Errorf("limit %d: the counts must be of every match: %+v", limit, result)
		}
	}
	four, err := ix.Lookup(Query{CPE: cpeHTTPD, Version: "2.4.29", Components: builtInComponents(t), Limit: 4})
	if err != nil {
		t.Fatal(err)
	}
	if got := vulnIDs(four.Vulnerabilities); len(got) != 4 || got[3] != "CVE-2099-51000" {
		t.Errorf("limit 4: %v, want the three known-exploited matches and the highest-scored unscoped one", got)
	}
}
