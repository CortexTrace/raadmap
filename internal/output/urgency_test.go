package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// wantWrapped fails for each wanted sentence the report lacks, reading the
// report with its line breaks and indents taken out, so a sentence that the
// report wrapped over several lines is still found.
func wantWrapped(t *testing.T, text string, wanted ...string) {
	t.Helper()
	flat := strings.Join(strings.Fields(text), " ")
	for _, want := range wanted {
		if !strings.Contains(flat, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
}

// idsOf lists the identifiers of a list, in order.
func idsOf(list []Vulnerability) []string {
	ids := make([]string, 0, len(list))
	for _, v := range list {
		ids = append(ids, v.ID)
	}
	return ids
}

// urgencyOrder is a list in the order MoreUrgent must give it. The comment on
// each entry says which rule places it there.
var urgencyOrder = []Vulnerability{
	// Known to be exploited: first whatever the scope, by score.
	{ID: "A1", KnownExploited: true, Score: 9.0, Scope: ScopeClient},
	{ID: "A2", KnownExploited: true, Score: 7.5},
	{ID: "A3", KnownExploited: true, Score: 3.1, Scope: "module:mod_one"},
	{ID: "A4", KnownExploited: true, Score: 2.0, Scope: "region:north"},
	// No scope: by score, then likelihood, then the later date, then the
	// identifier, then the product.
	{ID: "B1", Score: 6.0},
	{ID: "B2", Score: 5.0, Likelihood: 0.9},
	{ID: "B3", Score: 5.0, Likelihood: 0.1, Published: "2099-02-01"},
	{ID: "B4", Score: 5.0, Likelihood: 0.1, Published: "2099-01-01"},
	{ID: "B5", Score: 5.0, Likelihood: 0.1, Published: "2098-01-01", Product: "Alpha"},
	{ID: "B5", Score: 5.0, Likelihood: 0.1, Published: "2098-01-01", Product: "Beta"},
	{ID: "B6", Score: 5.0, Likelihood: 0.1, Published: "2098-01-01"},
	// Scoped: each kind together, by score.
	{ID: "C1", Score: 9.9, Scope: "module:mod_one"},
	{ID: "C2", Score: 1.0, Scope: "module:mod_two"},
	{ID: "D1", Score: 10, Scope: ScopeClient},
	{ID: "D2", Score: 4.0, Scope: ScopeClient},
	{ID: "E1", Score: 10, Scope: "region:north"},
}

// TestMoreUrgentOrder checks the one comparator: every entry of urgencyOrder
// is more urgent than every later one and never the other way round, and a
// shuffled copy sorts back into that order.
func TestMoreUrgentOrder(t *testing.T) {
	for i, a := range urgencyOrder {
		for _, b := range urgencyOrder[i+1:] {
			if !MoreUrgent(a, b) || MoreUrgent(b, a) {
				t.Errorf("%s (%+v) must come before %s (%+v)", a.ID, a, b.ID, b)
			}
		}
		if MoreUrgent(a, a) {
			t.Errorf("%s must not come before itself", a.ID)
		}
	}
	shuffled := slices.Clone(urgencyOrder)
	rand.New(rand.NewSource(1)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	SortVulnerabilities(shuffled)
	if !slices.Equal(shuffled, urgencyOrder) {
		t.Errorf("sorted = %v, want %v", idsOf(shuffled), idsOf(urgencyOrder))
	}
}

// TestShortenNeverCutsAKnownExploitedMatch checks the one rule for cutting a
// list: every known-exploited match is kept, then the highest scores
// whatever their scope, and what is kept is in reporting order.
func TestShortenNeverCutsAKnownExploitedMatch(t *testing.T) {
	all := idsOf(urgencyOrder)
	exploited := []string{"A1", "A2", "A3", "A4"}
	cases := []struct {
		limit int
		want  []string
	}{
		{0, all}, {-1, all}, {100, all}, {len(urgencyOrder), all},
		// Four are known to be exploited, so no limit goes below four.
		{1, exploited}, {3, exploited}, {4, exploited},
		// Then the highest scores: the two scored 10 and the one scored
		// 9.9 are scoped, and are kept before any unscoped 6.0 or 5.0.
		{5, []string{"A1", "A2", "A3", "A4", "D1"}},
		{6, []string{"A1", "A2", "A3", "A4", "D1", "E1"}},
		{7, []string{"A1", "A2", "A3", "A4", "C1", "D1", "E1"}},
		{8, []string{"A1", "A2", "A3", "A4", "B1", "C1", "D1", "E1"}},
		// Of two with the same score the one with no scope is kept: the
		// last to go are the scoped 4.0 and 1.0.
		{14, []string{"A1", "A2", "A3", "A4", "B1", "B2", "B3", "B4", "B5", "B5", "B6", "C1", "D1", "E1"}},
		{15, []string{"A1", "A2", "A3", "A4", "B1", "B2", "B3", "B4", "B5", "B5", "B6", "C1", "D1", "D2", "E1"}},
	}
	shuffled := slices.Clone(urgencyOrder)
	rand.New(rand.NewSource(2)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	before := slices.Clone(shuffled)
	for _, c := range cases {
		if got := idsOf(Shorten(shuffled, c.limit)); !slices.Equal(got, c.want) {
			t.Errorf("Shorten(limit %d) kept %v, want %v", c.limit, got, c.want)
		}
	}
	if !slices.Equal(shuffled, before) {
		t.Error("Shorten changed the list it was given")
	}
	if got := Sorted(shuffled); !slices.Equal(got, urgencyOrder) {
		t.Errorf("Sorted = %v, want the reporting order", idsOf(got))
	}
	if CountKnownExploited(urgencyOrder) != 4 || CountScoped(urgencyOrder) != 8 {
		t.Errorf("counts: %d known exploited, %d scoped", CountKnownExploited(urgencyOrder), CountScoped(urgencyOrder))
	}
}

// TestALimitNeverDropsAHighScoreForItsScope checks the case the rule was
// written for: with room for one, a scoped match scored 9.8 is kept and an
// unscoped one scored 5.9 is left out, never the other way round.
func TestALimitNeverDropsAHighScoreForItsScope(t *testing.T) {
	list := []Vulnerability{
		{ID: "LOW", Score: 5.9},
		{ID: "HIGH", Score: 9.8, Scope: "module:mod_one"},
	}
	if got := idsOf(Shorten(list, 1)); !slices.Equal(got, []string{"HIGH"}) {
		t.Errorf("a limit of one kept %v, want the scoped 9.8", got)
	}
	// With room for both, the unscoped one is still listed first.
	if got := idsOf(Shorten(list, 2)); !slices.Equal(got, []string{"LOW", "HIGH"}) {
		t.Errorf("both kept in the order %v, want the unscoped one first", got)
	}
}

// TestWritersListInReportingOrder checks that the JSON lines and the XML
// list a record's vulnerabilities in reporting order whatever order the
// record holds them in, and leave the record as it was.
func TestWritersListInReportingOrder(t *testing.T) {
	rec := exploitedScopedRecord()
	want := idsOf(Sorted(rec.Vulnerabilities))
	rand.New(rand.NewSource(3)).Shuffle(len(rec.Vulnerabilities), func(i, j int) {
		rec.Vulnerabilities[i], rec.Vulnerabilities[j] = rec.Vulnerabilities[j], rec.Vulnerabilities[i]
	})
	held := idsOf(rec.Vulnerabilities)
	if slices.Equal(held, want) {
		t.Fatal("the shuffle left the list in reporting order; the test would prove nothing")
	}
	report := reportOf(rec)

	var lines bytes.Buffer
	if err := WriteReport(&lines, FormatJSONLines, report); err != nil {
		t.Fatal(err)
	}
	var port Record
	if err := json.Unmarshal(bytes.SplitN(lines.Bytes(), []byte("\n"), 2)[0], &port); err != nil {
		t.Fatal(err)
	}
	if got := idsOf(port.Vulnerabilities); !slices.Equal(got, want) {
		t.Errorf("JSON lines list %v, want the reporting order %v", got, want)
	}

	var streamed bytes.Buffer
	if err := NewWriter(&streamed).Write(rec); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(streamed.Bytes(), bytes.SplitAfterN(lines.Bytes(), []byte("\n"), 2)[0]) {
		t.Error("a record written as the scan runs is not in the order of the finished report")
	}

	var document bytes.Buffer
	if err := WriteReport(&document, FormatXML, report); err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, element := range strings.Split(document.String(), "<raad:vulnerability id=\"")[1:] {
		listed = append(listed, element[:strings.Index(element, "\"")])
	}
	if !slices.Equal(listed, want) {
		t.Errorf("the XML lists %v, want the reporting order %v", listed, want)
	}
	if !slices.Equal(idsOf(report.Records[0].Vulnerabilities), held) {
		t.Error("a writer changed the order of the record it was given")
	}
}

// TestListSectionAndHeadings checks where an entry sits in a sorted list and
// the one line above each kind of scope.
func TestListSectionAndHeadings(t *testing.T) {
	cases := []struct {
		v    Vulnerability
		want int
	}{
		{Vulnerability{}, ScopeKindService},
		{Vulnerability{Scope: ScopeClient}, ScopeKindClient},
		{Vulnerability{Scope: "module:mod_one"}, ScopeKindModule},
		{Vulnerability{Scope: "region:north"}, ScopeKindOther},
		{Vulnerability{Scope: ScopeClient, KnownExploited: true}, ScopeKindService},
		{Vulnerability{Scope: "module:mod_one", KnownExploited: true}, ScopeKindService},
	}
	for _, c := range cases {
		if got := ListSection(c.v); got != c.want {
			t.Errorf("ListSection(%+v) = %d, want %d", c.v, got, c.want)
		}
	}
	if ScopeHeading(ScopeKindService) != "" {
		t.Error("the entries that may apply to the service need no line above them")
	}
	for kind, opening := range map[int]string{ScopeKindModule: "Needs a module: ", ScopeKindClient: "Client-side: ", ScopeKindOther: "Other scope: "} {
		if !strings.HasPrefix(ScopeHeading(kind), opening) {
			t.Errorf("ScopeHeading(%d) = %q, want it to open with %q", kind, ScopeHeading(kind), opening)
		}
	}
}

// exploitedScopedRecord is a port with twelve unscoped matches that score
// high and three known-exploited ones that score low, two of them scoped.
// Before, the scoped ones were sorted after every unscoped match and a short
// list cut them.
func exploitedScopedRecord() Record {
	rec := Record{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Product: "Example Server", Version: "2.4.1"}
	for i := range 12 {
		rec.Vulnerabilities = append(rec.Vulnerabilities, Vulnerability{ID: "CVE-2099-60" + string(rune('A'+i)), Score: 9.5, Match: MatchVersion})
	}
	rec.Vulnerabilities = append(rec.Vulnerabilities,
		Vulnerability{ID: "CVE-2099-7001", Score: 3.0, KnownExploited: true, Match: MatchVersion, Scope: "module:mod_one"},
		Vulnerability{ID: "CVE-2099-7002", Score: 2.0, KnownExploited: true, Match: MatchVersion, Scope: ScopeClient},
		Vulnerability{ID: "CVE-2099-7003", Score: 1.0, KnownExploited: true, Match: MatchVersion},
		Vulnerability{ID: "CVE-2099-7004", Score: 8.0, Match: MatchVersion, Scope: "module:mod_two"},
	)
	return rec
}

// TestTextListsKnownExploitedFirstWhateverTheScope checks the readable
// report: the known-exploited matches lead the list and are all shown at the
// default limit and at a limit of one, each saying its scope on its own line.
func TestTextListsKnownExploitedFirstWhateverTheScope(t *testing.T) {
	for _, options := range []TextOptions{{}, {MaxVulnerabilities: 1}, {MaxVulnerabilities: 2}} {
		text := textOf(t, reportOf(exploitedScopedRecord()), options)
		order := positions(t, text,
			"Vulnerabilities (16 matched: 13 may apply to this service; 3 client-side or needing a module)",
			"CVE-2099-7001  -  3.0  KNOWN EXPLOITED  version match, not confirmed  needs mod_one",
			"CVE-2099-7002  -  2.0  KNOWN EXPLOITED  version match, not confirmed  client-side",
			"CVE-2099-7003  -  1.0  KNOWN EXPLOITED  version match, not confirmed",
			"none of them is known to be exploited",
		)
		if !slices.IsSorted(order) {
			t.Errorf("limit %d: the known-exploited entries are out of order (%v):\n%s", options.MaxVulnerabilities, order, text)
		}
		if first := strings.Index(text, "CVE-2099-60"); first >= 0 && first < order[3] {
			t.Errorf("limit %d: an entry not known to be exploited is listed before one that is:\n%s", options.MaxVulnerabilities, text)
		}
	}
	short := textOf(t, reportOf(exploitedScopedRecord()), TextOptions{MaxVulnerabilities: 1})
	wantWrapped(t, short, "and 13 more, 1 of them client-side or needing a module; none of them is known to be exploited.")
	if strings.Contains(short, "CVE-2099-60") || strings.Contains(short, "Needs a module:") {
		t.Errorf("a limit of 1 lists the three known-exploited entries and nothing else:\n%s", short)
	}
}

// TestEveryListingFormatSaysHowManyMatched checks that a reader of the
// readable report, the JSON lines or the XML can tell a port's list was cut:
// the record says how many matched in all.
func TestEveryListingFormatSaysHowManyMatched(t *testing.T) {
	rec := exploitedScopedRecord()
	rec.Vulnerabilities = rec.Vulnerabilities[:15]
	rec.VulnerabilitiesMatched, rec.VulnerabilitiesScoped = 109, 58
	report := reportOf(rec)

	text := textOf(t, report, TextOptions{})
	wantWrapped(t, text,
		"Vulnerabilities (109 matched: 51 may apply to this service; 58 client-side or needing a module)",
		"and 99 more, 56 of them client-side or needing a module; none of them is known to be exploited. "+
			`The JSON lines and XML reports list 15 of the 109; scan with "--vuln-limit 0" for every one.`,
		"Vulnerabilities: 109 matched (51 may apply to the services found; 58 client-side or needing a module), "+
			"3 known to be exploited; 109 not confirmed by a test.",
	)

	var lines bytes.Buffer
	if err := WriteReport(&lines, FormatJSONLines, report); err != nil {
		t.Fatal(err)
	}
	var port Record
	if err := json.Unmarshal(bytes.SplitN(lines.Bytes(), []byte("\n"), 2)[0], &port); err != nil {
		t.Fatal(err)
	}
	if port.VulnerabilitiesMatched != 109 || port.VulnerabilitiesScoped != 58 || len(port.Vulnerabilities) != 15 {
		t.Errorf("JSON lines: matched %d, scoped %d, listed %d", port.VulnerabilitiesMatched, port.VulnerabilitiesScoped, len(port.Vulnerabilities))
	}
	wantLines(t, lines.String(), `"vulnerabilities_matched":109,"vulnerabilities_scoped":58`)

	var document bytes.Buffer
	if err := WriteReport(&document, FormatXML, report); err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(document.Bytes(), new(struct{})); err != nil {
		t.Fatalf("the XML does not parse: %v", err)
	}
	wantLines(t, document.String(), `vulnerabilities_matched="109" vulnerabilities_scoped="58"`)
	if got := strings.Count(document.String(), "<raad:vulnerability "); got != 15 {
		t.Errorf("XML: %d vulnerability elements, want 15", got)
	}
}

// TestARecordThatDoesNotSayCountsWhatItLists checks a record filled by hand,
// without the totals: the report counts its list.
func TestARecordThatDoesNotSayCountsWhatItLists(t *testing.T) {
	rec := exploitedScopedRecord()
	if matched, scoped := rec.vulnerabilityTotals(); matched != 16 || scoped != 3 {
		t.Errorf("totals of a record that does not say = %d and %d, want 16 and 3", matched, scoped)
	}
	rec.VulnerabilitiesMatched, rec.VulnerabilitiesScoped = 2, 99
	if matched, scoped := rec.vulnerabilityTotals(); matched != 16 || scoped != 16 {
		t.Errorf("totals smaller than the list or larger than the matches = %d and %d, want 16 and 16", matched, scoped)
	}
}

// TestALongVulnerabilityRowKeepsItsColumns checks a row too long for the
// report's width, which a known-exploited entry with a scope often is: its
// columns are written as they stand, in line with the rows around it, and
// only what does not fit moves to the next line.
func TestALongVulnerabilityRowKeepsItsColumns(t *testing.T) {
	rec := exploitedScopedRecord()
	rec.Vulnerabilities = []Vulnerability{
		{ID: "CVE-2099-9001", Severity: "critical", Score: 9.1, KnownExploited: true, Likelihood: 0.999, Match: MatchVersion,
			Scope: "module:mod_one", Product: "Example Server"},
		{ID: "CVE-2099-9002", Severity: "high", Score: 7.5, Match: MatchVersion},
	}
	text := textOf(t, reportOf(rec), TextOptions{})
	wantLines(t, text,
		"      CVE-2099-9001  critical  9.1  KNOWN EXPLOITED  likelihood 99.9%  version match, not confirmed\n"+
			"          needs mod_one  for Example Server\n",
		"      CVE-2099-9002  high      7.5  version match, not confirmed\n",
	)
	// At a width where only two columns fit, those two still stand as
	// they are and the rest follows on the lines below.
	narrow := textOf(t, reportOf(rec), TextOptions{Width: 30})
	wantLines(t, narrow, "\n      CVE-2099-9001  critical\n", "\n      CVE-2099-9002  high\n")
}

// TestAWrappedRowKeepsTheGapBetweenColumns checks the columns a long row
// carries over to its further lines: those that share a line are still set
// apart by the gap between columns, and a column too long for one line is
// wrapped like prose.
func TestAWrappedRowKeepsTheGapBetweenColumns(t *testing.T) {
	cases := []struct {
		text  string
		width int
		want  []string
	}{
		{"needs mod_one  for Example Server", 40, []string{"needs mod_one  for Example Server"}},
		{"needs mod_one  for Example Server", 20, []string{"needs mod_one", "for Example Server"}},
		{"one  two  three  four", 10, []string{"one  two", "three", "four"}},
		{"a column of many words that is too long  next", 20, []string{"a column of many", "words that is too", "long  next"}},
		{"", 10, []string{""}},
	}
	for _, c := range cases {
		if got := wrapColumns(c.text, c.width); !slices.Equal(got, c.want) {
			t.Errorf("wrapColumns(%q, %d) = %q, want %q", c.text, c.width, got, c.want)
		}
	}
	// In a report: the scope and the product of a long row stay two
	// columns on the line they move to.
	rec := exploitedScopedRecord()
	rec.Vulnerabilities = []Vulnerability{{ID: "CVE-2099-9001", Severity: "critical", Score: 9.1, KnownExploited: true,
		Likelihood: 0.999, Match: MatchVersion, Scope: "module:mod_one", Product: "Example Server"}}
	text := textOf(t, reportOf(rec), TextOptions{})
	if !strings.Contains(text, "\n          needs mod_one  for Example Server\n") {
		t.Errorf("the continued row lost the gap between its columns:\n%s", text)
	}
}
