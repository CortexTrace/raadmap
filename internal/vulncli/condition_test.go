package vulncli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// These tests look up an invented product whose records are published under
// a condition: only on one operating system. The source is a stand-in on
// this machine.

// conditionTable is the product identifier table of the invented product,
// with the operating systems its records name: two of one family and one of
// another.
const conditionTable = `dictionary:
  name: test
  url: https://example.org/dictionary
  checked: "2099-01-02"
products:
  - product: Example Suite
    cpe: [a:example:suite]
operating_systems:
  - os: Alpine
    cpe: [o:alpinelinux:alpine_linux]
    family: linux
  - os: Debian
    cpe: [o:debian:debian_linux]
    family: linux
  - os: Windows
    cpe: [o:microsoft:windows]
`

// conditionRecord is one invented record of the stand-in source.
type conditionRecord struct {
	// id is in the made-up range.
	id string
	// score is the base score.
	score string
	// exploited is the date the record entered the catalogue of
	// vulnerabilities known to be exploited, or "".
	exploited string
	// system is the operating system the record is published for
	// ("vendor:product"), or "" for a record with no condition.
	system string
}

// conditionRecords are the invented records: two known to be exploited and
// published for one system each, one of the same kind that is not known to
// be exploited, and an ordinary one.
var conditionRecords = []conditionRecord{
	{"CVE-2099-90001", "8.1", "2099-01-03", "alpinelinux:alpine_linux"},
	{"CVE-2099-90002", "9.9", "", "alpinelinux:alpine_linux"},
	{"CVE-2099-90003", "7.0", "2099-01-03", "microsoft:windows"},
	{"CVE-2099-90004", "5.0", "", ""},
}

// conditionPage is the stand-in's answer for the invented product, holding
// the records given. A record for one system is published the way the
// source publishes them: the product and the system joined by AND, the
// system not marked vulnerable.
func conditionPage(records []conditionRecord) string {
	const product = `{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:example:suite:*:*:*:*:*:*:*:*","versionEndExcluding":"3.0"}]}`
	var entries []string
	for _, r := range records {
		configuration := `{"nodes":[` + product + `]}`
		if r.system != "" {
			configuration = fmt.Sprintf(`{"operator":"AND","nodes":[%s,{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:%s:*:*:*:*:*:*:*:*"}]}]}`,
				product, r.system)
		}
		entries = append(entries, fmt.Sprintf(`{"cve":{"id":%q,"published":"2099-01-02T03:04:05.000","vulnStatus":"Analyzed","cisaExploitAdd":%q,`+
			`"descriptions":[{"lang":"en","value":"A made-up fault in the suite."}],`+
			`"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":%s,"baseSeverity":"HIGH"}}]},`+
			`"configurations":[%s]}}`, r.id, r.exploited, r.score, configuration))
	}
	return fmt.Sprintf(`{"resultsPerPage":%d,"startIndex":0,"totalResults":%d,"timestamp":"2099-01-02T03:04:05.678","vulnerabilities":[%s]}`,
		len(entries), len(entries), strings.Join(entries, ","))
}

// conditionHarness returns a function that runs one lookup of the invented
// product in an index of conditionRecords.
func conditionHarness(t *testing.T) func(args ...string) (int, string) {
	t.Helper()
	return conditionHarnessOf(t, conditionRecords)
}

// conditionHarnessOf is conditionHarness for an index of the records given.
func conditionHarnessOf(t *testing.T, records []conditionRecord) func(args ...string) (int, string) {
	t.Helper()
	return lookupHarness(t, map[string]string{cpe.FileName: conditionTable}, conditionPage(records))
}

// lookupJSON runs one lookup with -json and decodes what it prints.
func lookupJSON(t *testing.T, lookup func(args ...string) (int, string), args ...string) lookupReport {
	t.Helper()
	status, text := lookup(append([]string{"-json"}, args...)...)
	var report lookupReport
	if err := json.Unmarshal([]byte(text), &report); status != ExitOK || err != nil {
		t.Fatalf("lookup -json %v exited %d: %v\n%s", args, status, err, text)
	}
	return report
}

// conditions maps each listed identifier to the condition it carries.
func conditions(list []output.Vulnerability) map[string]string {
	out := map[string]string{}
	for _, v := range list {
		out[v.ID] = v.Condition
	}
	return out
}

// TestLookupListsAKnownExploitedMatchWithItsCondition holds the lookup to
// a record it must never leave out: a record known to be exploited and
// published for one operating system is listed although no system was
// named, with the condition on a line of its own, and the closing lines say
// what was listed and what was left out.
func TestLookupListsAKnownExploitedMatchWithItsCondition(t *testing.T) {
	lookup := conditionHarness(t)
	status, text := lookup("Example", "Suite", "2.0")
	if status != ExitOK {
		t.Fatalf("lookup exited %d:\n%s", status, text)
	}
	for _, want := range []string{
		"CVE-2099-90001  high 8.1  known exploited  published 2099-01-02\n    Condition: applies only on Alpine, which was not named.\n",
		"CVE-2099-90003  high 7.0  known exploited  published 2099-01-02\n    Condition: applies only on Windows, which was not named.\n",
		"CVE-2099-90004  high 5.0  published 2099-01-02\n    A made-up fault in the suite.\n",
		"3 matched.",
		"Listed with a condition: 2 known to be exploited, each published under a condition that was not named; its line says which.",
		"Left out: 1 published as applying only to one edition or build of the product, only together with another product such as one operating system, " +
			"or with no release named; none of them is known to be exploited.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the lookup lacks %q:\n%s", want, text)
		}
	}
	for _, absent := range []string{"CVE-2099-90002", "Ruled out"} {
		if strings.Contains(text, absent) {
			t.Errorf("the lookup must not print %q:\n%s", absent, text)
		}
	}

	report := lookupJSON(t, lookup, "Example", "Suite", "2.0")
	want := map[string]string{
		"CVE-2099-90001": "applies only on Alpine, which was not named",
		"CVE-2099-90003": "applies only on Windows, which was not named",
		"CVE-2099-90004": "",
	}
	if got := conditions(report.Vulnerabilities); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("-json lists %v, want %v", got, want)
	}
	if report.Total != 3 || report.KnownExploited != 2 || report.Conditional != 1 || report.RuledOutTotal != 0 ||
		report.RuledOutKnownExploited != 0 || len(report.RuledOut) != 0 {
		t.Errorf("-json counts: %+v; want total 3, known exploited 2, conditional 1, ruled out 0", report)
	}

	// No limit removes one of them.
	limited := lookupJSON(t, lookup, "-limit", "1", "Example", "Suite", "2.0")
	if got := conditions(limited.Vulnerabilities); len(got) != 2 || got["CVE-2099-90001"] == "" || got["CVE-2099-90003"] == "" {
		t.Errorf("-limit 1 lists %v, want both matches known to be exploited, each with its condition", got)
	}
}

// ruledOutEntries maps each entry ruled out to itself, by identifier.
func ruledOutEntries(list []output.RuledOut) map[string]output.RuledOut {
	out := map[string]output.RuledOut{}
	for _, r := range list {
		out[r.ID] = r
	}
	return out
}

// TestLookupWithTheSystemNamed checks -os: the system named makes a record
// for it an ordinary match, rules out a record for a system of another
// family, and leaves open a record for another system of its own family.
// A record ruled out is not a match and is counted with none. One that is
// known to be exploited is listed all the same, after the matches, with its
// condition and with the system named as what ruled it out; one that is not
// is counted and listed nowhere.
func TestLookupWithTheSystemNamed(t *testing.T) {
	lookup := conditionHarness(t)
	onAlpine := lookupJSON(t, lookup, "-os", "Alpine", "Example", "Suite", "2.0")
	want := map[string]string{"CVE-2099-90001": "", "CVE-2099-90002": "", "CVE-2099-90004": ""}
	if got := conditions(onAlpine.Vulnerabilities); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("-os Alpine lists %v, want %v", got, want)
	}
	if onAlpine.Conditional != 0 || onAlpine.RuledOutTotal != 1 || onAlpine.RuledOutKnownExploited != 1 {
		t.Errorf("-os Alpine counts: %+v; want nothing left out and the record for Windows ruled out", onAlpine)
	}
	wantEntry := output.RuledOut{ID: "CVE-2099-90003", Severity: "high", Score: 7.0, KnownExploited: true, Published: "2099-01-02",
		Summary: "A made-up fault in the suite.", Condition: "applies only on Windows", RuledOutBy: "-os names Alpine"}
	if got := onAlpine.RuledOut; len(got) != 1 || got[0] != wantEntry {
		t.Errorf("-os Alpine: ruled_out = %+v, want only %+v", got, wantEntry)
	}
	// The record ruled out is in neither count of matches.
	if onAlpine.Total != 3 || onAlpine.KnownExploited != 1 {
		t.Errorf("-os Alpine: total %d, known exploited %d; want 3 and 1, without the record ruled out", onAlpine.Total, onAlpine.KnownExploited)
	}

	status, text := lookup("-os", "Debian", "Example", "Suite", "2.0")
	if status != ExitOK {
		t.Fatalf("lookup exited %d:\n%s", status, text)
	}
	for _, want := range []string{
		"CVE-2099-90001  high 8.1  known exploited  published 2099-01-02\n    Condition: applies only on Alpine, which was not named.\n",
		"\n\n" + output.RuledOutHeading + "\n" +
			"CVE-2099-90003  high 7.0  known exploited  published 2099-01-02\n" +
			"    Condition: applies only on Windows; ruled out because -os names Debian.\n" +
			"    A made-up fault in the suite.\n" +
			"\n2 matched.\n",
		"Left out: 1 published",
		"Ruled out: 1 published only for an operating system of another family than the one named with -os; " +
			`1 of them known to be exploited, listed above after "Ruled out:" and counted with no match.`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("-os Debian lacks %q:\n%s", want, text)
		}
	}
	if matches, _, _ := strings.Cut(text, output.RuledOutHeading); strings.Contains(matches, "CVE-2099-90003") {
		t.Errorf("-os Debian must not list the record published for Windows among the matches:\n%s", text)
	}

	onWindows := lookupJSON(t, lookup, "-os", "Windows", "Example", "Suite", "2.0")
	if got := conditions(onWindows.Vulnerabilities); len(got) != 2 || got["CVE-2099-90003"] != "" {
		t.Errorf("-os Windows lists %v, want the record for Windows as an ordinary match and the ordinary one", got)
	}
	if onWindows.RuledOutTotal != 2 || onWindows.RuledOutKnownExploited != 1 || onWindows.Conditional != 0 {
		t.Errorf("-os Windows counts: %+v; want both records for Alpine ruled out, one of them known to be exploited", onWindows)
	}
	entries := ruledOutEntries(onWindows.RuledOut)
	if got := entries["CVE-2099-90001"]; len(entries) != 1 || got.Condition != "applies only on Alpine" || got.RuledOutBy != "-os names Windows" {
		t.Errorf("-os Windows: ruled_out = %+v, want only CVE-2099-90001; the one not known to be exploited is counted and not listed", onWindows.RuledOut)
	}
}

// TestLookupLimitNeverShortensTheRuledOutList checks that -limit, which
// shortens the list of matches, leaves a record that was ruled out and is
// known to be exploited in both forms of the answer.
func TestLookupLimitNeverShortensTheRuledOutList(t *testing.T) {
	lookup := conditionHarness(t)
	limited := lookupJSON(t, lookup, "-limit", "1", "-os", "Alpine", "Example", "Suite", "2.0")
	if len(limited.Vulnerabilities) >= limited.Total {
		t.Fatalf("-limit 1 lists %d of %d matches; the test needs a list that was cut", len(limited.Vulnerabilities), limited.Total)
	}
	if got := limited.RuledOut; len(got) != 1 || got[0].ID != "CVE-2099-90003" {
		t.Errorf("-limit 1: ruled_out = %+v, want the record for Windows still listed", got)
	}
	if _, text := lookup("-limit", "1", "-os", "Alpine", "Example", "Suite", "2.0"); !strings.Contains(text, "CVE-2099-90003") {
		t.Errorf("-limit 1 leaves the record that was ruled out from the readable answer:\n%s", text)
	}
}

// TestLookupWithNoMatchStillListsWhatWasRuledOut checks a version nothing
// matches but one record ruled out: the answer says nothing matched and
// still lists the record, and -json writes an empty list of matches and an
// empty list of records ruled out as lists, never as null.
func TestLookupWithNoMatchStillListsWhatWasRuledOut(t *testing.T) {
	lookup := conditionHarnessOf(t, conditionRecords[2:3]) // the record for Windows alone
	status, text := lookup("-os", "Debian", "Example", "Suite", "2.0")
	if status != ExitOK {
		t.Fatalf("lookup exited %d:\n%s", status, text)
	}
	for _, want := range []string{
		output.RuledOutHeading + "\nCVE-2099-90003  high 7.0  known exploited",
		"Condition: applies only on Windows; ruled out because -os names Debian.",
		"\n\nNo published vulnerability in the index matches this version.\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the lookup lacks %q:\n%s", want, text)
		}
	}
	_, raw := lookup("-json", "Example", "Suite", "2.0")
	for _, want := range []string{`"ruled_out": []`, `"ruled_out_total": 0`, `"ruled_out_known_exploited": 0`} {
		if !strings.Contains(raw, want) {
			t.Errorf("-json with nothing ruled out lacks %s:\n%s", want, raw)
		}
	}
}
