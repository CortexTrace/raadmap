package vuln

import (
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// CPE names used by the matching tests.
const (
	cpeOpenSSH     = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
	cpeHTTPD       = "cpe:2.3:a:apache:http_server"
	platformDebian = "o:debian:debian_linux"
)

// fixtureRecords is how many distinct records the fixtures put in the
// index: every record of both products, less the withdrawn one and the one
// that names the product only as a platform, with the shared record once.
const fixtureRecords = 12

// TestMatchAppliesRangesAndOrder checks which records match a version and
// the order they are returned in: known-exploited first, then by score.
func TestMatchAppliesRangesAndOrder(t *testing.T) {
	ix, _, _ := buildIndex(t)
	got := ix.Match(cpeOpenSSH, "9.6p1")
	want := []string{"CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10008", "CVE-2099-10007"}
	if !slices.Equal(vulnIDs(got), want) {
		t.Fatalf("Match = %v, want %v", vulnIDs(got), want)
	}
	for _, v := range got {
		if v.Match != output.MatchVersion || v.Confirmed {
			t.Errorf("%s: Match %q Confirmed %v, want %q and false", v.ID, v.Match, v.Confirmed, output.MatchVersion)
		}
	}
	first := got[0]
	if !first.KnownExploited || first.Severity != "high" || first.Score != 8.1 || first.Likelihood != 0.6231 || first.Published != "2099-01-01" {
		t.Errorf("first match = %+v", first)
	}
	if first.Summary != "A made-up race in the example server lets a remote client run code before sign-in." {
		t.Errorf("summary = %q, want the first sentence only", first.Summary)
	}
	if got[1].Severity != "critical" || got[2].Score != 7.5 || got[2].Severity != "high" {
		t.Errorf("scores: %+v, %+v (the primary source's score must win)", got[1], got[2])
	}
	if got[3].Severity != "low" || got[3].Score != 2.1 {
		t.Errorf("version 2 score: %+v", got[3])
	}
}

// TestMatchOtherVersions checks versions on each side of the ranges.
func TestMatchOtherVersions(t *testing.T) {
	ix, _, _ := buildIndex(t)
	cases := []struct {
		cpe, version string
		want         []string
	}{
		{cpeOpenSSH, "9.5", []string{"CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10003", "CVE-2099-10007"}},
		{cpeOpenSSH, "9.8p1", []string{"CVE-2099-10007"}},
		{cpeOpenSSH, "8.4", []string{"CVE-2099-10003", "CVE-2099-10007"}},
		{cpeHTTPD, "2.4.49", []string{"CVE-2099-20001", "CVE-2099-20002"}},
		{cpeHTTPD, "2.4.1", []string{"CVE-2099-10001", "CVE-2099-20005", "CVE-2099-20002"}},
		{cpeHTTPD, "2.4.70", nil},
		{cpeHTTPD, "", nil},
		{"cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*", "", []string{"CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10008", "CVE-2099-10007"}},
		{"cpe:2.3:a:example:unknown", "1.0", nil},
		{"not a name", "1.0", nil},
	}
	for _, c := range cases {
		if got := vulnIDs(ix.Match(c.cpe, c.version)); !slices.Equal(got, c.want) && (len(got) != 0 || len(c.want) != 0) {
			t.Errorf("Match(%q, %q) = %v, want %v", c.cpe, c.version, got, c.want)
		}
	}
}

// TestKnownExploitedFromEitherSource checks that a record is marked from
// the catalogue, and also from the NVD's own field when the catalogue file
// does not list it.
func TestKnownExploitedFromEitherSource(t *testing.T) {
	ix, _, _ := buildIndex(t)
	got := ix.Match(cpeHTTPD, "2.4.49")
	if len(got) != 2 || !got[0].KnownExploited || got[0].ID != "CVE-2099-20001" || got[0].Likelihood != 0.944 {
		t.Fatalf("Match = %+v", got)
	}
	if got[1].KnownExploited || got[1].Score != 0 || got[1].Severity != "" {
		t.Errorf("a record with no score must report none: %+v", got[1])
	}
}

// TestConditionalStatements checks that a vulnerability published for one
// operating system only is left out until that system is named.
func TestConditionalStatements(t *testing.T) {
	ix, _, _ := buildIndex(t)
	plain, err := ix.Lookup(Query{CPE: cpeOpenSSH, Version: "9.6p1"})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Total != 4 || plain.Conditional != 1 || !plain.Covered {
		t.Errorf("plain lookup: total %d conditional %d covered %v, want 4, 1, true", plain.Total, plain.Conditional, plain.Covered)
	}
	onDebian, err := ix.Lookup(Query{CPE: cpeOpenSSH, Version: "9.6p1", Platforms: []string{platformDebian}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10008", "CVE-2099-10004", "CVE-2099-10007"}
	if !slices.Equal(vulnIDs(onDebian.Vulnerabilities), want) || onDebian.Conditional != 0 {
		t.Errorf("lookup on Debian = %v (conditional %d), want %v", vulnIDs(onDebian.Vulnerabilities), onDebian.Conditional, want)
	}
	onOther, _ := ix.Lookup(Query{CPE: cpeOpenSSH, Version: "9.6p1", Platforms: []string{"o:example:other"}})
	if onOther.Total != 4 || onOther.Conditional != 1 {
		t.Errorf("lookup on another system: total %d conditional %d, want 4 and 1", onOther.Total, onOther.Conditional)
	}
}

// TestPlatformOnlyAndRejectedRecordsAreLeftOut checks that a record which
// names the product only as the platform of something else, and a
// withdrawn record, never reach the index.
func TestPlatformOnlyAndRejectedRecordsAreLeftOut(t *testing.T) {
	ix, _, _ := buildIndex(t)
	for _, id := range []string{"CVE-2099-10005", "CVE-2099-10006"} {
		if _, ok := ix.data.Records[id]; ok {
			t.Errorf("%s is in the index and must not be", id)
		}
	}
	if ix.Manifest.Vulnerabilities != fixtureRecords || len(ix.data.Records) != fixtureRecords {
		t.Errorf("index holds %d records (manifest says %d), want %d", len(ix.data.Records), ix.Manifest.Vulnerabilities, fixtureRecords)
	}
}

// TestEditionLimits checks records published for one edition or build of a
// product: they are left out and counted until the query says the product
// is that edition, and a plug-in filed under the product's name is never
// taken for the product itself.
func TestEditionLimits(t *testing.T) {
	ix, _, _ := buildIndex(t)
	cases := []struct {
		version         string
		editions        []string
		want            []string
		wantConditional int
	}{
		// 2.4.49 with no edition known: the enterprise-only record, the
		// plug-in and the record whose plain range ended earlier are left
		// out and counted.
		{"2.4.49", nil, []string{"CVE-2099-20001", "CVE-2099-20002"}, 3},
		{"2.4.49", []string{"enterprise"}, []string{"CVE-2099-20001", "CVE-2099-20003", "CVE-2099-20005", "CVE-2099-20002"}, 1},
		{"2.4.49", []string{"community"}, []string{"CVE-2099-20001", "CVE-2099-20002"}, 3},
		{"2.4.49", []string{"otherprogram"}, []string{"CVE-2099-20001", "CVE-2099-20004", "CVE-2099-20002"}, 2},
		// A plain statement applies whatever the edition.
		{"2.4.5", nil, []string{"CVE-2099-20005", "CVE-2099-20002"}, 2},
		// CVE-2099-20006 covers 2.4.53 once for the community edition and
		// once for the enterprise edition, so with no edition known it
		// applies whichever this is.
		{"2.4.53", nil, []string{"CVE-2099-20006", "CVE-2099-20002"}, 3},
		{"2.4.53", []string{"enterprise"}, []string{"CVE-2099-20003", "CVE-2099-20005", "CVE-2099-20006", "CVE-2099-20002"}, 1},
		{"2.4.53", []string{"community"}, []string{"CVE-2099-20006", "CVE-2099-20002"}, 3},
		// A known edition is never overruled by that rule.
		{"2.4.53", []string{"otheredition"}, []string{"CVE-2099-20002"}, 4},
		// 2.4.56 is past its enterprise range and inside its community
		// range: one edition only, so it is left out until that is known.
		{"2.4.56", nil, []string{"CVE-2099-20002"}, 4},
		{"2.4.56", []string{"community"}, []string{"CVE-2099-20006", "CVE-2099-20002"}, 3},
	}
	for _, c := range cases {
		result, err := ix.Lookup(Query{CPE: cpeHTTPD, Version: c.version, Editions: c.editions})
		if err != nil {
			t.Fatal(err)
		}
		if got := vulnIDs(result.Vulnerabilities); !slices.Equal(got, c.want) || result.Conditional != c.wantConditional {
			t.Errorf("version %s editions %v = %v with %d left out, want %v with %d", c.version, c.editions, got, result.Conditional, c.want, c.wantConditional)
		}
	}
}

// TestLookupMergesNames checks a product filed under more than one
// identifier: one answer, each vulnerability once, and a vulnerability that
// applies under one name is not also counted as left out under another.
func TestLookupMergesNames(t *testing.T) {
	ix, _, _ := buildIndex(t)
	// CVE-2099-10001 has a statement for each product; asking under both
	// names at version 2.4.1 must list it once.
	merged, err := ix.Lookup(Query{CPE: cpeHTTPD, Also: []string{cpeOpenSSH, cpeHTTPD, "cpe:2.3:a:example:unknown"}, Version: "2.4.1", Limit: -1})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, id := range vulnIDs(merged.Vulnerabilities) {
		seen[id]++
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("%s is listed %d times", id, n)
		}
	}
	if seen["CVE-2099-10001"] != 1 || seen["CVE-2099-20002"] != 1 || seen["CVE-2099-10003"] != 1 {
		t.Errorf("merged answer = %v, want records from both products", vulnIDs(merged.Vulnerabilities))
	}
	if merged.Total != len(merged.Vulnerabilities) || !merged.Covered {
		t.Errorf("merged: total %d listed %d covered %v", merged.Total, len(merged.Vulnerabilities), merged.Covered)
	}
	if !slices.Equal(merged.Uncovered, []string{"a:example:unknown"}) {
		t.Errorf("Uncovered = %v, want the one product the index was not built for", merged.Uncovered)
	}
	if _, err := ix.Lookup(Query{CPE: cpeHTTPD, Also: []string{"not a name"}, Version: "1.0"}); err == nil {
		t.Error("a malformed name in Also must be an error")
	}
}

// TestLimitAndCoverage checks the bound on a result and the difference
// between "nothing found" and "not looked up".
func TestLimitAndCoverage(t *testing.T) {
	ix, _, _ := buildIndex(t)
	limited, _ := ix.Lookup(Query{CPE: cpeOpenSSH, Version: "9.6p1", Limit: 2})
	if len(limited.Vulnerabilities) != 2 || limited.Total != 4 {
		t.Errorf("limit 2: %d listed of %d, want 2 of 4", len(limited.Vulnerabilities), limited.Total)
	}
	all, _ := ix.Lookup(Query{CPE: cpeOpenSSH, Version: "9.6p1", Limit: -1})
	if len(all.Vulnerabilities) != 4 {
		t.Errorf("no limit: %d listed, want 4", len(all.Vulnerabilities))
	}
	none, _ := ix.Lookup(Query{CPE: "cpe:2.3:a:example:nothing", Version: "1.0"})
	if !none.Covered || none.Total != 0 {
		t.Errorf("covered product with no records: %+v", none)
	}
	unknown, _ := ix.Lookup(Query{CPE: "cpe:2.3:a:example:unknown", Version: "1.0"})
	if unknown.Covered {
		t.Error("a product the index was not built for must report Covered false")
	}
	if _, err := ix.Lookup(Query{CPE: "openssh", Version: "1.0"}); err == nil {
		t.Error("a malformed CPE name must be an error")
	}
}

// TestSummaryIsSafeToPrint checks that control characters and terminal
// escape sequences in a description never reach a summary.
func TestSummaryIsSafeToPrint(t *testing.T) {
	ix, _, _ := buildIndex(t)
	summary := ix.data.Records["CVE-2099-10007"].Summary
	if summary != "A made-up old fault in every release, [31m with control characters in its text." {
		t.Errorf("summary = %q", summary)
	}
	if strings.ContainsAny(summary, "\x1b\x07\r\n\x00") {
		t.Errorf("summary %q still holds control characters", summary)
	}
}

// TestSummariseBounds checks the cut of a long description.
func TestSummariseBounds(t *testing.T) {
	long := strings.Repeat("word ", 200)
	got := summarise(long)
	if n := len([]rune(got)); n > maxSummaryRunes || !strings.HasSuffix(got, ellipsis) {
		t.Errorf("summary has %d runes and ends %q", n, got[len(got)-5:])
	}
	if got := summarise("Fixed in e.g. version 2. Another sentence follows here."); got != "Fixed in e.g. version 2." {
		t.Errorf("summarise = %q", got)
	}
	if got := summarise(""); got != "" {
		t.Errorf("summarise of nothing = %q", got)
	}
}
