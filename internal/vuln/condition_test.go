package vuln

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// The records below are invented, like those of scope_test.go. They are
// published under conditions: only on one operating system, only for one
// edition, or with no release named.

// Product identifiers of the systems the conditional records name.
const (
	platformAlpine  = "o:alpinelinux:alpine_linux"
	platformUbuntu  = "o:canonical:ubuntu_linux"
	platformWindows = "o:microsoft:windows"
	// platformUnlisted is a system the product identifier table has no row
	// for, so nothing is known of its family.
	platformUnlisted = "o:example:rare_system"
	// besideProduct is an application a record needs beside the product.
	besideProduct = "a:example:library"
)

// conditionalCase is one invented record published under a condition.
type conditionalCase struct {
	// id is in the made-up range.
	id string
	// exploited marks the record as known to be exploited.
	exploited bool
	// score is the record's base score.
	score float64
	// criteria are the record's statements.
	criteria []Criterion
}

// conditionalCases are the records of conditionalIndex. The K records are
// known to be exploited and the N records are not; U is an ordinary match.
var conditionalCases = []conditionalCase{
	{"CVE-2099-80001", true, 8.1, []Criterion{{With: []string{platformAlpine}}}},
	{"CVE-2099-80002", true, 7.0, []Criterion{{Only: []string{"enterprise"}}}},
	{"CVE-2099-80003", true, 10, []Criterion{{Version: cpe.NotApplicable, With: []string{platformUbuntu, platformDebian}}}},
	{"CVE-2099-80004", true, 9.0, []Criterion{{With: []string{platformWindows}}}},
	{"CVE-2099-80005", true, 6.0, []Criterion{{With: []string{platformUnlisted}}}},
	{"CVE-2099-80006", true, 5.0, []Criterion{{With: []string{besideProduct}}}},
	{"CVE-2099-81001", false, 9.9, []Criterion{{With: []string{platformAlpine}}}},
	{"CVE-2099-81002", false, 9.8, []Criterion{{Version: cpe.NotApplicable}}},
	{"CVE-2099-81003", false, 9.7, []Criterion{{With: []string{platformWindows}}}},
	{"CVE-2099-81004", false, 9.6, []Criterion{{Only: []string{"enterprise"}}}},
	{"CVE-2099-82001", false, 4.0, []Criterion{{}}},
}

// Counts of conditionalCases.
const (
	// conditionalExploited is how many of the records are known to be
	// exploited; every one of them is published under a condition.
	conditionalExploited = 6
	// conditionalOthers is how many conditional records are not known to
	// be exploited.
	conditionalOthers = 4
)

// conditionalIndex builds an opened index of one product holding
// conditionalCases.
func conditionalIndex(productID string) *Index {
	ix := &Index{covered: map[string]bool{productID: true}}
	ix.data.Records = map[string]record{}
	ix.data.Products = map[string][]applicability{}
	for _, c := range conditionalCases {
		ix.data.Records[c.id] = record{Score: c.score, Severity: "high", Exploited: c.exploited, Summary: "A made-up fault."}
		ix.data.Products[productID] = append(ix.data.Products[productID], applicability{ID: c.id, Criteria: c.criteria})
	}
	return ix
}

// conditionsOf maps each listed identifier to the condition it is listed
// under ("" for an ordinary match).
func conditionsOf(list []output.Vulnerability) map[string]string {
	out := map[string]string{}
	for _, v := range list {
		out[v.ID] = v.Condition
	}
	return out
}

// conditionalLookup looks OpenSSH 9.6p1 up in conditionalIndex with the
// given changes to the query, and checks the rule that must hold whatever
// the query says: every record known to be exploited is either listed or
// counted as ruled out, and none is among those left out.
func conditionalLookup(t *testing.T, change func(q *Query)) Result {
	t.Helper()
	ix := conditionalIndex(idOpenSSH.String())
	q := Query{CPE: cpeOpenSSH, Version: "9.6p1", Table: builtInIdentifiers(t), Limit: NoLimit}
	if change != nil {
		change(&q)
	}
	result, err := ix.Lookup(q)
	if err != nil {
		t.Fatal(err)
	}
	listed := output.CountKnownExploited(result.Vulnerabilities)
	if listed != result.KnownExploited {
		t.Errorf("%d known-exploited matches are listed, yet the result counts %d", listed, result.KnownExploited)
	}
	if listed+result.RuledOutKnownExploited != conditionalExploited {
		t.Errorf("%d listed and %d ruled out do not account for the %d records known to be exploited",
			listed, result.RuledOutKnownExploited, conditionalExploited)
	}
	accounted := result.Total + result.Conditional + result.RuledOut
	if accounted != len(conditionalCases) {
		t.Errorf("listed %d, left out %d and ruled out %d do not add up to the %d records",
			result.Total, result.Conditional, result.RuledOut, len(conditionalCases))
	}
	if leftOut := result.Conditional; leftOut > conditionalOthers {
		t.Errorf("%d left out, more than the %d conditional records not known to be exploited: one known to be exploited was left out",
			leftOut, conditionalOthers)
	}
	return result
}

// TestAKnownExploitedMatchIsListedWithItsCondition holds the matcher to a
// record it must never leave out: a record known to be exploited whose
// condition the query neither met nor ruled out is listed with the
// condition stated, and counted as known exploited; the same kind of record
// that is not known to be exploited is left out and counted.
func TestAKnownExploitedMatchIsListedWithItsCondition(t *testing.T) {
	result := conditionalLookup(t, nil)
	want := map[string]string{
		"CVE-2099-80001": "applies only on Alpine, which this scan did not establish",
		"CVE-2099-80002": `applies only to the edition or build "enterprise", which this scan did not establish`,
		"CVE-2099-80003": "applies only on Ubuntu or Debian, which this scan did not establish; " +
			"the record names no release of the product, so the version was not compared",
		"CVE-2099-80004": "applies only on Windows, which this scan did not establish",
		"CVE-2099-80005": "applies only on " + platformUnlisted + ", which this scan did not establish",
		"CVE-2099-80006": "applies only together with " + besideProduct + ", which this scan did not establish",
		"CVE-2099-82001": "",
	}
	got := conditionsOf(result.Vulnerabilities)
	for id, condition := range want {
		if listed, ok := got[id]; !ok || listed != condition {
			t.Errorf("%s: listed %v with the condition %q, want %q", id, ok, listed, condition)
		}
	}
	if len(got) != len(want) {
		t.Errorf("listed %v, want exactly %d entries", vulnIDs(result.Vulnerabilities), len(want))
	}
	if result.KnownExploited != conditionalExploited || result.Conditional != conditionalOthers || result.RuledOut != 0 {
		t.Errorf("known exploited %d, left out %d, ruled out %d; want %d, %d and 0",
			result.KnownExploited, result.Conditional, result.RuledOut, conditionalExploited, conditionalOthers)
	}
	// Known-exploited first, by score, whatever the condition.
	wantHead := []string{"CVE-2099-80003", "CVE-2099-80004", "CVE-2099-80001", "CVE-2099-80002", "CVE-2099-80005", "CVE-2099-80006"}
	if ids := vulnIDs(result.Vulnerabilities); len(ids) < len(wantHead) || !slices.Equal(ids[:len(wantHead)], wantHead) {
		t.Errorf("the list is %v, want it to open with %v", ids, wantHead)
	}
}

// TestNoLimitCutsAConditionalKnownExploitedMatch checks that a limit of one
// still lists every record known to be exploited, conditional or not.
func TestNoLimitCutsAConditionalKnownExploitedMatch(t *testing.T) {
	result := conditionalLookup(t, func(q *Query) { q.Limit = 1 })
	if len(result.Vulnerabilities) != conditionalExploited || output.CountConditioned(result.Vulnerabilities) != conditionalExploited {
		t.Errorf("a limit of 1 lists %v, want the %d known to be exploited, each with its condition",
			vulnIDs(result.Vulnerabilities), conditionalExploited)
	}
	if result.Total != conditionalExploited+1 {
		t.Errorf("Total = %d, want every match counted whatever the limit", result.Total)
	}
}

// TestAMetConditionGivesAnOrdinaryMatch checks that naming the system or
// the edition turns a conditional record into an ordinary match, known to be
// exploited or not, with no condition stated.
func TestAMetConditionGivesAnOrdinaryMatch(t *testing.T) {
	onAlpine := conditionalLookup(t, func(q *Query) { q.Platforms = []string{platformAlpine} })
	got := conditionsOf(onAlpine.Vulnerabilities)
	for _, id := range []string{"CVE-2099-80001", "CVE-2099-81001"} {
		if condition, ok := got[id]; !ok || condition != "" {
			t.Errorf("on Alpine, %s: listed %v with the condition %q, want an ordinary match", id, ok, condition)
		}
	}
	enterprise := conditionalLookup(t, func(q *Query) { q.Editions = []string{"enterprise"} })
	got = conditionsOf(enterprise.Vulnerabilities)
	for _, id := range []string{"CVE-2099-80002", "CVE-2099-81004"} {
		if condition, ok := got[id]; !ok || condition != "" {
			t.Errorf("for the enterprise edition, %s: listed %v with the condition %q, want an ordinary match", id, ok, condition)
		}
	}
}

// TestARuledOutConditionExcludesTheRecord checks the ruling: a system of
// another family rules a record out, known to be exploited or not, and the
// result counts it; a system of the same family, a system the table does
// not know and a product that is not an operating system rule nothing out.
func TestARuledOutConditionExcludesTheRecord(t *testing.T) {
	onDebian := conditionalLookup(t, func(q *Query) { q.Platforms = []string{platformDebian} })
	got := conditionsOf(onDebian.Vulnerabilities)
	for _, id := range []string{"CVE-2099-80004", "CVE-2099-81003"} {
		if _, listed := got[id]; listed {
			t.Errorf("on Debian, %s is listed although it is published for Windows only", id)
		}
	}
	if onDebian.RuledOut != 2 || onDebian.RuledOutKnownExploited != 1 {
		t.Errorf("on Debian: ruled out %d, %d of them known to be exploited; want 2 and 1", onDebian.RuledOut, onDebian.RuledOutKnownExploited)
	}
	stillOpen := map[string]string{
		// Alpine is of Debian's family: one distribution does not rule
		// another out.
		"CVE-2099-80001": "applies only on Alpine, which this scan did not establish",
		// Debian is established, so only the missing release is left.
		"CVE-2099-80003": "the record names no release of the product, so the version was not compared",
		"CVE-2099-80005": "applies only on " + platformUnlisted + ", which this scan did not establish",
		"CVE-2099-80006": "applies only together with " + besideProduct + ", which this scan did not establish",
	}
	for id, condition := range stillOpen {
		if listed, ok := got[id]; !ok || listed != condition {
			t.Errorf("on Debian, %s: listed %v with the condition %q, want %q", id, ok, listed, condition)
		}
	}

	onWindows := conditionalLookup(t, func(q *Query) { q.Platforms = []string{platformWindows} })
	got = conditionsOf(onWindows.Vulnerabilities)
	if condition, ok := got["CVE-2099-80004"]; !ok || condition != "" {
		t.Errorf("on Windows, the record for Windows must be an ordinary match: listed %v, condition %q", ok, condition)
	}
	for _, id := range []string{"CVE-2099-80001", "CVE-2099-80003", "CVE-2099-81001"} {
		if _, listed := got[id]; listed {
			t.Errorf("on Windows, %s is listed although it is published for Linux systems only", id)
		}
	}
	if onWindows.RuledOut != 3 || onWindows.RuledOutKnownExploited != 2 {
		t.Errorf("on Windows: ruled out %d, %d of them known to be exploited; want 3 and 2", onWindows.RuledOut, onWindows.RuledOutKnownExploited)
	}
}

// TestWithoutATableNothingIsRuledOut checks a query that gives no product
// identifier table: systems are named by their identifiers and no system
// rules another out, because their families are not known.
func TestWithoutATableNothingIsRuledOut(t *testing.T) {
	result := conditionalLookup(t, func(q *Query) { q.Table, q.Platforms = nil, []string{platformDebian} })
	if result.RuledOut != 0 {
		t.Errorf("ruled out %d without a table, want none", result.RuledOut)
	}
	want := "applies only on " + platformWindows + ", which this scan did not establish"
	if got := conditionsOf(result.Vulnerabilities)["CVE-2099-80004"]; got != want {
		t.Errorf("condition = %q, want %q", got, want)
	}
}

// TestALookupClosesAConditionInItsOwnWords checks Query.Unmet.
func TestALookupClosesAConditionInItsOwnWords(t *testing.T) {
	result := conditionalLookup(t, func(q *Query) { q.Unmet = UnmetByLookup })
	if got, want := conditionsOf(result.Vulnerabilities)["CVE-2099-80001"], "applies only on Alpine, which was not named"; got != want {
		t.Errorf("condition = %q, want %q", got, want)
	}
}

// TestConditionTextBounds checks the wording of long and mixed conditions:
// a long list of systems is counted beyond its first names, different
// conditions are given as alternatives, each once, and a statement that
// names a release is worded in preference to one that names none.
func TestConditionTextBounds(t *testing.T) {
	facts := known{table: builtInIdentifiers(t)}
	many := []string{platformWindows, platformDebian, platformUbuntu, platformAlpine, "o:freebsd:freebsd", "o:openbsd:openbsd"}
	cases := []struct {
		name string
		open []unmet
		want string
	}{
		{"many systems", []unmet{{with: many}},
			"applies only on Windows, Debian, Ubuntu, Alpine or 2 more, which this scan did not establish"},
		{"a system and an edition together", []unmet{{with: []string{platformAlpine}, only: []string{"lts", "arm64"}}},
			`applies only on Alpine and to the edition or build "lts" or "arm64", which this scan did not establish`},
		{"alternatives, each once", []unmet{{with: []string{platformAlpine}}, {only: []string{"enterprise"}}, {with: []string{platformAlpine}}},
			`applies only on Alpine; or only to the edition or build "enterprise", which this scan did not establish`},
		{"more alternatives than are worded", []unmet{{only: []string{"a"}}, {only: []string{"b"}}, {only: []string{"c"}}, {only: []string{"d"}}},
			`applies only to the edition or build "a"; or only to the edition or build "b"; or only to the edition or build "c"` +
				"; or under another condition the record states, which this scan did not establish"},
		{"a named release is worded before a missing one", []unmet{{noRelease: true, with: []string{platformDebian}}, {with: []string{platformAlpine}}},
			"applies only on Alpine, which this scan did not establish"},
		{"no release and nothing else", []unmet{{noRelease: true}},
			"the record names no release of the product, so the version was not compared"},
	}
	for _, c := range cases {
		if got := facts.conditionText(c.open, UnmetByScan); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// matchesOf maps each listed identifier to how it was matched
// (output.Vulnerability.Match).
func matchesOf(list []output.Vulnerability) map[string]string {
	out := map[string]string{}
	for _, v := range list {
		out[v.ID] = v.Match
	}
	return out
}

// TestTheMatchKindAgreesWithTheCondition checks the rule that keeps a match
// and its condition from contradicting each other: a match is one from the
// product alone exactly when its condition says that the version was not
// compared, and one from the version otherwise.
func TestTheMatchKindAgreesWithTheCondition(t *testing.T) {
	facts := known{table: builtInIdentifiers(t)}
	cases := []struct {
		name string
		open []unmet
		want string
	}{
		{"no release and nothing else", []unmet{{noRelease: true}}, output.MatchProduct},
		{"no release beside a system", []unmet{{noRelease: true, with: []string{platformDebian}}}, output.MatchProduct},
		{"every statement names no release", []unmet{{noRelease: true}, {noRelease: true, only: []string{"lts"}}}, output.MatchProduct},
		{"a release on one system", []unmet{{with: []string{platformAlpine}}}, output.MatchVersion},
		{"a release for one edition", []unmet{{only: []string{"enterprise"}}}, output.MatchVersion},
		{"one statement names a release and one does not", []unmet{{noRelease: true, with: []string{platformDebian}}, {with: []string{platformAlpine}}},
			output.MatchVersion},
	}
	for _, c := range cases {
		got := matchKind(c.open)
		if got != c.want {
			t.Errorf("%s: the match is from the %s, want the %s", c.name, got, c.want)
		}
		notCompared := strings.Contains(facts.conditionText(c.open, UnmetByScan), conditionNoRelease)
		if notCompared != (got == output.MatchProduct) {
			t.Errorf("%s: the condition says the version was not compared: %t; the match is from the %s", c.name, notCompared, got)
		}
	}
}

// TestARecordThatNamesNoReleaseIsAProductMatch holds the matcher to a
// record that must not read as a version match: a record known to be
// exploited that names no release is listed, and its match is one from the
// product alone, never one from the version, which was not compared. That
// holds while the record's system is still open and once it is established.
// Every other match, conditional or not, stays a match from the version,
// and none is confirmed.
func TestARecordThatNamesNoReleaseIsAProductMatch(t *testing.T) {
	const noRelease = "CVE-2099-80003"
	queries := map[string]func(q *Query){
		"with no system stated": nil,
		"on Debian":             func(q *Query) { q.Platforms = []string{platformDebian} },
	}
	for name, change := range queries {
		result := conditionalLookup(t, change)
		got := matchesOf(result.Vulnerabilities)
		if got[noRelease] != output.MatchProduct {
			t.Errorf("%s, %s: Match = %q, want %q", name, noRelease, got[noRelease], output.MatchProduct)
		}
		for _, v := range result.Vulnerabilities {
			if v.ID != noRelease && v.Match != output.MatchVersion {
				t.Errorf("%s, %s: Match = %q, want %q: its record names a release", name, v.ID, v.Match, output.MatchVersion)
			}
			if v.Confirmed {
				t.Errorf("%s, %s: no test ran, so the match must not be confirmed", name, v.ID)
			}
		}
	}
}

// productMatchIn is how each format of a scan's results marks an entry
// matched from the product alone.
var productMatchIn = map[string]string{
	output.FormatText:      "product match, version not compared",
	output.FormatJSONLines: `"match":"product"`,
	output.FormatXML:       `match="product"`,
}

// TestScanListsAConditionalKnownExploitedMatchInEveryMachineFormat takes a
// conditional record through a scan: the record is in the port's list with its
// condition, the summary counts it as listed and as known exploited, and
// the readable report, the JSON lines and the XML all carry it with the
// condition. An address whose own services state a system of another family
// rules the record out, and the summary counts that.
func TestScanListsAConditionalKnownExploitedMatchInEveryMachineFormat(t *testing.T) {
	ix := conditionalIndex(idOpenSSH.String())
	records := []output.Record{{Host: "127.0.0.1", IP: "127.0.0.1", Port: 22, Protocol: output.ProtocolTCP,
		State: output.StateOpen, Service: "ssh", Product: "OpenSSH", Version: "9.6p1"}}
	summary := Annotate(records, builtInIdentifiers(t), ix, AnnotateOptions{})
	rec := records[0]
	const condition = "applies only on Alpine, which this scan did not establish"
	if got := conditionsOf(rec.Vulnerabilities)["CVE-2099-80001"]; got != condition {
		t.Fatalf("the record lists CVE-2099-80001 with the condition %q, want %q", got, condition)
	}
	wantSummary := Summary{Identified: 1, Checked: 1, Matched: 1, Vulnerabilities: conditionalExploited + 1,
		KnownExploited: conditionalExploited, Conditioned: conditionalExploited, Conditional: conditionalOthers}
	if fmt.Sprint(summary) != fmt.Sprint(wantSummary) {
		t.Errorf("summary = %+v, want %+v", summary, wantSummary)
	}
	if rec.VulnerabilitiesMatched != conditionalExploited+1 {
		t.Errorf("the record says %d matched, want %d", rec.VulnerabilitiesMatched, conditionalExploited+1)
	}

	report := output.Report{Records: records, Stats: output.Stats{Hosts: 1, Ports: 1, Open: 1,
		HostDetails: []output.Host{{IP: "127.0.0.1", Up: true, Open: 1}}}}
	// The record that names no release is matched from the product alone,
	// and every format says so where it says how the match was made.
	wanted := map[string][]string{
		output.FormatText: {"CVE-2099-80001  high  8.1  KNOWN EXPLOITED  version match, not confirmed\n" +
			"          Condition: " + condition + ".\n",
			"CVE-2099-80003  high  10.0  KNOWN EXPLOITED\n          product match, version not compared\n",
			fmt.Sprintf("%d known to be exploited", conditionalExploited)},
		output.FormatJSONLines: {`"id":"CVE-2099-80001","severity":"high","score":8.1,"known_exploited":true,"match":"version","confirmed":false,` +
			`"summary":"A made-up fault.","condition":"` + condition + `"`,
			`"id":"CVE-2099-80003","severity":"high","score":10,"known_exploited":true,"match":"product","confirmed":false,`},
		output.FormatXML: {`<raad:vulnerability id="CVE-2099-80001" severity="high" score="8.1" known_exploited="true" match="version" ` +
			`confirmed="false" summary="A made-up fault." condition="` + condition + `">`,
			`<raad:vulnerability id="CVE-2099-80003" severity="high" score="10" known_exploited="true" match="product" confirmed="false" `},
	}
	for format, wants := range wanted {
		out := rendered(t, format, report)
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("the %s output lacks %q:\n%s", format, want, out)
			}
		}
		if got, want := strings.Count(out, productMatchIn[format]), 1; got != want {
			t.Errorf("the %s output marks %d entries as matched from the product alone, want %d: only one record names no release",
				format, got, want)
		}
		for _, c := range conditionalCases {
			if listed := strings.Contains(out, c.id); listed != (c.exploited || len(c.criteria[0].With)+len(c.criteria[0].Only) == 0 && !c.criteria[0].namesNoRelease()) {
				t.Errorf("the %s output: %s listed = %v (known exploited %v)", format, c.id, listed, c.exploited)
			}
		}
	}

	// The same server on an address whose web server states Windows: the
	// records for Linux systems are ruled out, the one for Windows is an
	// ordinary match.
	mixed := []output.Record{
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 22, Protocol: output.ProtocolTCP, State: output.StateOpen,
			Service: "ssh", Product: "OpenSSH", Version: "9.6p1"},
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: output.ProtocolTCP, State: output.StateOpen,
			Service: "http", OS: "Windows"},
	}
	ruled := Annotate(mixed, builtInIdentifiers(t), ix, AnnotateOptions{})
	got := conditionsOf(mixed[0].Vulnerabilities)
	if _, listed := got["CVE-2099-80001"]; listed {
		t.Error("an address that states Windows must rule out the record published for Alpine")
	}
	if condition, ok := got["CVE-2099-80004"]; !ok || condition != "" {
		t.Errorf("the record for Windows must be an ordinary match there: listed %v, condition %q", ok, condition)
	}
	if ruled.RuledOut != 3 || ruled.RuledOutKnownExploited != 2 {
		t.Errorf("ruled out %d, %d of them known to be exploited; want 3 and 2", ruled.RuledOut, ruled.RuledOutKnownExploited)
	}
}
