package vulncli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// These tests look up an invented product whose records name its parts, with
// a database folder that lists those parts, and check that the lookup marks
// and orders the matches by scope. The source is a stand-in on this machine.

// suiteTable is the product identifier table of the invented product.
const suiteTable = `dictionary:
  name: test
  url: https://example.org/dictionary
  checked: "2099-01-02"
products:
  - product: Example Suite
    cpe: [a:example:suite]
`

// suiteComponents lists the invented product's parts.
const suiteComponents = `products:
  - id: example:suite
    name: Example Suite
    server:
      - names: [exsd]
        source: https://example.org/programs
        read: "2099-01-02"
    client:
      - names: [exs]
        source: https://example.org/programs
        read: "2099-01-02"
    modules:
      - names: [mod_one]
        source: https://example.org/modules
        read: "2099-01-02"
`

// suiteRecords are the invented records, as identifier, score, description
// and the date the record was added to the catalogue of vulnerabilities
// known to be exploited (empty for one that is not in it). A client-side one
// scores highest, and the one known to be exploited is client-side and
// scores lowest.
var suiteRecords = [][4]string{
	{"CVE-2099-70001", "9.9", "exs in the suite before 3.0 trusts a file name a server sends.", ""},
	{"CVE-2099-70002", "8.8", "mod_one in the suite before 3.0 reads past a buffer.", ""},
	{"CVE-2099-70003", "4.0", "exsd in the suite before 3.0 keeps a session open too long.", ""},
	{"CVE-2099-70004", "2.0", "exs in the suite before 3.0 runs a command a server names.", "2099-01-03"},
}

// suitePage is the stand-in's answer for the invented product.
func suitePage() string {
	var entries []string
	for _, r := range suiteRecords {
		entries = append(entries, fmt.Sprintf(`{"cve":{"id":%q,"published":"2099-01-02T03:04:05.000","vulnStatus":"Analyzed","cisaExploitAdd":%q,`+
			`"descriptions":[{"lang":"en","value":%q}],`+
			`"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":%s,"baseSeverity":"HIGH"}}]},`+
			`"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:example:suite:*:*:*:*:*:*:*:*","versionEndExcluding":"3.0"}]}]}]}}`,
			r[0], r[3], r[2], r[1]))
	}
	return fmt.Sprintf(`{"resultsPerPage":%d,"startIndex":0,"totalResults":%d,"timestamp":"2099-01-02T03:04:05.678","vulnerabilities":[%s]}`,
		len(entries), len(entries), strings.Join(entries, ","))
}

// suiteHarness builds an index of the invented product and returns a
// function that runs one lookup in it and gives the exit status and
// everything printed. withComponents puts the list of the product's parts
// in the database folder.
func suiteHarness(t *testing.T, withComponents bool) func(args ...string) (int, string) {
	t.Helper()
	files := map[string]string{cpe.FileName: suiteTable}
	if withComponents {
		files[components.FileName] = suiteComponents
	}
	return lookupHarness(t, files, suitePage())
}

// lookupHarness builds an index from one page of a stand-in source, with a
// database folder holding the given files, and returns a function that runs
// one lookup in it and gives the exit status and everything printed.
func lookupHarness(t *testing.T, files map[string]string, page string) func(args ...string) (int, string) {
	t.Helper()
	dbDir, indexDir := t.TempDir(), filepath.Join(t.TempDir(), "index")
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dbDir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(page))
	}))
	t.Cleanup(source.Close)
	var stdout, stderr bytes.Buffer
	e := env{stdout: &stdout, stderr: &stderr, getenv: func(string) string { return "" }, now: time.Now,
		endpoints: vuln.Endpoints{NVD: source.URL, KEV: source.URL, EPSS: source.URL}}
	if status := runCommand(t, e, "update", "-q", "-no-kev", "-no-epss", "-dir", indexDir, "-db", dbDir); status != ExitOK {
		t.Fatalf("update exited %d: %s", status, stderr.String())
	}
	return func(args ...string) (int, string) {
		stdout.Reset()
		stderr.Reset()
		status := runCommand(t, e, append([]string{"lookup", "-dir", indexDir, "-db", dbDir}, args...)...)
		return status, stdout.String() + stderr.String()
	}
}

// runCommand runs one vuln command in the given surroundings.
func runCommand(t *testing.T, e env, args ...string) int {
	t.Helper()
	return run(t.Context(), args, e)
}

// TestLookupListsScopedMatchesLast checks the readable lookup: the match
// known to be exploited first, although it is client-side and scores lowest,
// with its scope on its own line; then the match that may apply to a server;
// then the module's and the client's, each under the line that explains it,
// with the count split.
func TestLookupListsScopedMatchesLast(t *testing.T) {
	lookup := suiteHarness(t, true)
	status, text := lookup("Example", "Suite", "2.0")
	if status != ExitOK {
		t.Fatalf("lookup exited %d:\n%s", status, text)
	}
	wanted := []string{"CVE-2099-70004  high 2.0  known exploited  published 2099-01-02  client-side", "CVE-2099-70003",
		"Needs a module: ", "CVE-2099-70002  high 8.8  published 2099-01-02  needs mod_one",
		"Client-side: ", "CVE-2099-70001  high 9.9  published 2099-01-02  client-side", "4 matched.",
		"Of those matched: 1 may apply to a server of this product; 3 client-side or needing a module"}
	var at []int
	for _, want := range wanted {
		at = append(at, strings.Index(text, want))
	}
	if slices.Contains(at, -1) || !slices.IsSorted(at) {
		t.Errorf("the lookup must print %q in that order, found at %v:\n%s", wanted, at, text)
	}
}

// TestLookupJSONCarriesScope checks the machine-readable lookup.
func TestLookupJSONCarriesScope(t *testing.T) {
	lookup := suiteHarness(t, true)
	status, text := lookup("-json", "Example", "Suite", "2.0")
	if status != ExitOK {
		t.Fatalf("lookup -json exited %d:\n%s", status, text)
	}
	var report lookupReport
	if err := json.Unmarshal([]byte(text), &report); err != nil {
		t.Fatalf("the output does not parse: %v\n%s", err, text)
	}
	var scopes []string
	for _, v := range report.Vulnerabilities {
		scopes = append(scopes, v.Scope)
	}
	want := []string{output.ScopeClient, "", "module:mod_one", output.ScopeClient}
	if !slices.Equal(scopes, want) || report.Total != 4 || report.Scoped != 3 || report.KnownExploited != 1 {
		t.Errorf("scopes %q, total %d, scoped %d, known exploited %d; want %q, 4, 3 and 1",
			scopes, report.Total, report.Scoped, report.KnownExploited, want)
	}
}

// TestLookupLimitNeverCutsAKnownExploitedMatch checks -limit: the match
// known to be exploited is listed at any limit, although its scope and its
// score would place it last, and the closing lines count what was left out.
func TestLookupLimitNeverCutsAKnownExploitedMatch(t *testing.T) {
	lookup := suiteHarness(t, true)
	status, text := lookup("-limit", "1", "Example", "Suite", "2.0")
	if status != ExitOK {
		t.Fatalf("lookup exited %d:\n%s", status, text)
	}
	for _, want := range []string{"CVE-2099-70004",
		"4 matched. Listed: 1, those known to be exploited first. Not listed: 3, 2 of them client-side or needing a module; " +
			"none of them is known to be exploited. Use -limit 0 for all."} {
		if !strings.Contains(text, want) {
			t.Errorf("-limit 1 lacks %q:\n%s", want, text)
		}
	}
	for _, cut := range []string{"CVE-2099-70001", "CVE-2099-70002", "CVE-2099-70003"} {
		if strings.Contains(text, cut) {
			t.Errorf("-limit 1 must list only the match known to be exploited, yet it lists %s", cut)
		}
	}
	status, text = lookup("-json", "-limit", "2", "Example", "Suite", "2.0")
	var report lookupReport
	if err := json.Unmarshal([]byte(text), &report); status != ExitOK || err != nil {
		t.Fatalf("lookup -json exited %d: %v\n%s", status, err, text)
	}
	if len(report.Vulnerabilities) != 2 || report.Vulnerabilities[0].ID != "CVE-2099-70004" || report.Vulnerabilities[1].ID != "CVE-2099-70001" {
		t.Errorf("-limit 2 lists %+v, want the match known to be exploited, then the highest-scored of the rest whatever its scope", report.Vulnerabilities)
	}
	if report.Total != 4 || report.Scoped != 3 || report.KnownExploited != 1 {
		t.Errorf("the counts are of every match whatever the limit: %+v", report)
	}
}

// Where the keys of "vuln lookup -json" are documented: the file, the words
// that open their table and the heading that follows it.
const (
	lookupDocument  = "../../docs/VULNERABILITIES.md"
	lookupKeysStart = "**The keys of `-json`.**"
	lookupKeysEnd   = "\n### "
)

// TestLookupJSONKeysAreDocumented checks that every top-level key of
// "vuln lookup -json" has a row in the documentation's table of them.
func TestLookupJSONKeysAreDocumented(t *testing.T) {
	whole, err := os.ReadFile(lookupDocument)
	if err != nil {
		t.Fatal(err)
	}
	_, text, found := strings.Cut(string(whole), lookupKeysStart)
	if !found {
		t.Fatalf("%s has no table opened by %q", lookupDocument, lookupKeysStart)
	}
	text, _, _ = strings.Cut(text, lookupKeysEnd)
	fields := reflect.TypeOf(lookupReport{})
	for i := range fields.NumField() {
		key, _, _ := strings.Cut(fields.Field(i).Tag.Get("json"), ",")
		if key == "" || key == "-" {
			t.Errorf("the field %s has no JSON key", fields.Field(i).Name)
			continue
		}
		if !strings.Contains(text, "| `"+key+"` |") {
			t.Errorf("%s has no row for the key %q of \"vuln lookup -json\"", lookupDocument, key)
		}
	}
}

// TestLookupWithoutARowGivesNoScope checks that a database folder with no
// components table falls back to the built-in one, which has no row for the
// invented product, so the lookup reads as it always has: by score alone.
func TestLookupWithoutARowGivesNoScope(t *testing.T) {
	lookup := suiteHarness(t, false)
	status, text := lookup("Example", "Suite", "2.0")
	if status != ExitOK {
		t.Fatalf("lookup exited %d:\n%s", status, text)
	}
	first, last := strings.Index(text, "CVE-2099-70001"), strings.Index(text, "CVE-2099-70003")
	if first < 0 || last < first {
		t.Errorf("without a row the order is by score:\n%s", text)
	}
	for _, absent := range []string{"Client-side", "Needs a module", "Of those matched", "needs mod_one"} {
		if strings.Contains(text, absent) {
			t.Errorf("without a row the lookup must not print %q:\n%s", absent, text)
		}
	}
}

// TestLookupRefusesABrokenComponentsTable checks that a table that cannot
// be read stops the lookup with a message.
func TestLookupRefusesABrokenComponentsTable(t *testing.T) {
	dbDir := t.TempDir()
	for name, text := range map[string]string{cpe.FileName: suiteTable, components.FileName: "{{{"} {
		if err := os.WriteFile(filepath.Join(dbDir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	e := env{stdout: &stdout, stderr: &stderr, getenv: func(string) string { return "" }, now: time.Now}
	if status := runCommand(t, e, "lookup", "-dir", t.TempDir(), "-db", dbDir, "Example", "Suite", "2.0"); status != ExitFailed || !strings.Contains(stderr.String(), components.FileName) {
		t.Errorf("exit %d, stderr %q; want a failure that names %s", status, stderr.String(), components.FileName)
	}
}
