package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"slices"
	"strings"
	"testing"
)

// scopedRecord is an open port with a vulnerability of every kind of scope.
// They are in the worst order on purpose: the client-side one scores highest
// and the one that may apply to the service lowest.
func scopedRecord() Record {
	return Record{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Product: "Example Server", Version: "2.4.1",
		Vulnerabilities: []Vulnerability{
			{ID: "CVE-2099-5004", Score: 9.1, Match: MatchVersion, Scope: "region:north"},
			{ID: "CVE-2099-5003", Score: 9.9, Match: MatchVersion, Scope: ScopeClient},
			{ID: "CVE-2099-5002", Score: 9.0, Match: MatchVersion, Scope: ModuleScope([]string{"mod_one", "mod_two"})},
			{ID: "CVE-2099-5001", Score: 2.0, Match: MatchVersion},
		},
	}
}

// reportOf wraps records in a report of one address.
func reportOf(records ...Record) Report {
	return Report{Records: records, Stats: Stats{Hosts: 1, Ports: 1, Open: 1,
		HostDetails: []Host{{IP: "127.0.0.1", Up: true, Open: 1}}}}
}

// positions returns where each of the wanted strings first appears in text,
// failing the test for one that does not appear.
func positions(t *testing.T, text string, wanted ...string) []int {
	t.Helper()
	at := make([]int, len(wanted))
	for i, want := range wanted {
		if at[i] = strings.Index(text, want); at[i] < 0 {
			t.Fatalf("the report lacks %q:\n%s", want, text)
		}
	}
	return at
}

// TestScopeKindAndModules checks the reading of a Scope value.
func TestScopeKindAndModules(t *testing.T) {
	cases := []struct {
		scope   string
		kind    int
		modules []string
	}{
		{"", ScopeKindService, nil},
		{ScopeClient, ScopeKindClient, nil},
		{"module:mod_one", ScopeKindModule, []string{"mod_one"}},
		{"module:mod_one,mod_two", ScopeKindModule, []string{"mod_one", "mod_two"}},
		{"module:", ScopeKindOther, nil},
		{"region:north", ScopeKindOther, nil},
	}
	for _, c := range cases {
		if got := ScopeKind(c.scope); got != c.kind {
			t.Errorf("ScopeKind(%q) = %d, want %d", c.scope, got, c.kind)
		}
		if got := ScopeModules(c.scope); !slices.Equal(got, c.modules) {
			t.Errorf("ScopeModules(%q) = %q, want %q", c.scope, got, c.modules)
		}
	}
	if got := ModuleScope(nil); got != "" {
		t.Errorf("ModuleScope of no module = %q, want none", got)
	}
	if got := ModuleScope([]string{"mod_one", "mod_two"}); got != "module:mod_one,mod_two" {
		t.Errorf("ModuleScope = %q", got)
	}
}

// TestTextListsScopedVulnerabilitiesAfterTheOthers checks the order of the
// readable report, the line above each kind of scope, and the count.
func TestTextListsScopedVulnerabilitiesAfterTheOthers(t *testing.T) {
	text := textOf(t, reportOf(scopedRecord()), TextOptions{})
	order := positions(t, text,
		"Vulnerabilities (4 matched: 1 may apply to this service; 3 client-side or needing a module)",
		"CVE-2099-5001",
		"Needs a module: "+ScopeModuleNote[:40],
		"CVE-2099-5002",
		"Client-side: "+ScopeClientNote[:40],
		"CVE-2099-5003",
		"Other scope: ",
		"CVE-2099-5004",
	)
	if !slices.IsSorted(order) {
		t.Errorf("the entries and the lines above them are out of order (%v):\n%s", order, text)
	}
	wantLines(t, text,
		"CVE-2099-5002  -  9.0  version match, not confirmed  needs mod_one, mod_two",
		"CVE-2099-5003  -  9.9  version match, not confirmed  client-side",
		"CVE-2099-5004  -  9.1  version match, not confirmed  scope region:north",
		"Vulnerabilities: 4 matched (1 may apply to the services found; 3 client-side or needing a module), 0",
	)
	for _, heading := range []string{"Needs a module:", "Client-side:", "Other scope:"} {
		if got := strings.Count(text, heading); got != 1 {
			t.Errorf("%q is printed %d times, want once above its entries", heading, got)
		}
	}
}

// TestTextCutKeepsTheHighestScores checks that a limit on the entries listed
// keeps the highest scores whatever their scope, counts every match in the
// heading and says under the list how many were left out and of which kind.
func TestTextCutKeepsTheHighestScores(t *testing.T) {
	text := textOf(t, reportOf(scopedRecord()), TextOptions{MaxVulnerabilities: 2})
	wantWrapped(t, text, "CVE-2099-5003", "CVE-2099-5004", "Client-side:", "Other scope:",
		"and 2 more, 1 of them client-side or needing a module; none of them is known to be exploited. "+
			"The JSON lines and XML reports list every one.",
		"Vulnerabilities (4 matched: 1 may apply to this service; 3 client-side or needing a module)")
	for _, cut := range []string{"CVE-2099-5001", "CVE-2099-5002", "Needs a module:"} {
		if strings.Contains(text, cut) {
			t.Errorf("a limit of 2 must leave out %q, which scores lower than the two kept", cut)
		}
	}
}

// TestTextWithoutScopeIsAsBefore checks that a port whose vulnerabilities
// carry no scope and no product reads exactly as it always has.
func TestTextWithoutScopeIsAsBefore(t *testing.T) {
	rec := scopedRecord()
	rec.Vulnerabilities = []Vulnerability{{ID: "CVE-2099-5001", Score: 2.0, Match: MatchVersion}, {ID: "CVE-2099-5005", Score: 3.0, Match: MatchVersion}}
	text := textOf(t, reportOf(rec), TextOptions{})
	wantLines(t, text, "    Vulnerabilities (2 may apply)\n", "      CVE-2099-5005  -  3.0  version match, not confirmed\n",
		"Vulnerabilities: 2 may apply, 0 known to be exploited; 2 not confirmed by a test.")
	for _, absent := range []string{"Needs a module", "Client-side", "Other scope", "confirmed  for ", "needs "} {
		if strings.Contains(text, absent) {
			t.Errorf("a report with no scope and one product per port must not print %q:\n%s", absent, text)
		}
	}
}

// TestTextNamesTheProductOfEachVulnerability checks the words that say
// which product an entry is for on a port that names two.
func TestTextNamesTheProductOfEachVulnerability(t *testing.T) {
	rec := scopedRecord()
	rec.Via = &Via{Product: "Front Proxy", Version: "1.2", FingerprintID: "front-proxy"}
	rec.Vulnerabilities = []Vulnerability{
		{ID: "CVE-2099-5001", Score: 2.0, Match: MatchVersion, Product: "Example Server"},
		{ID: "CVE-2099-5006", Score: 7.0, Match: MatchVersion, Product: "Front Proxy"},
		{ID: "CVE-2099-5007", Score: 8.0, Match: MatchVersion, Product: "Front Proxy", Scope: ModuleScope([]string{"mod_one"})},
	}
	wantLines(t, textOf(t, reportOf(rec), TextOptions{}),
		"CVE-2099-5006  -  7.0  version match, not confirmed  for Front Proxy",
		"CVE-2099-5001  -  2.0  version match, not confirmed  for Example Server",
		"CVE-2099-5007  -  8.0  version match, not confirmed  needs mod_one  for Front Proxy",
	)
}

// TestAScopedVulnerabilityIsKeptWhereverVulnerabilitiesAreListed checks that
// the readable report, the JSON lines and the XML do not drop an entry for
// its scope, and where each carries the product and the scope. The line form
// carries no vulnerabilities at all.
func TestAScopedVulnerabilityIsKeptWhereverVulnerabilitiesAreListed(t *testing.T) {
	rec := scopedRecord()
	rec.Vulnerabilities[1].Product = "Example Server"
	report := reportOf(rec)

	var lines bytes.Buffer
	if err := WriteReport(&lines, FormatJSONLines, report); err != nil {
		t.Fatal(err)
	}
	var port Record
	if err := json.Unmarshal(bytes.SplitN(lines.Bytes(), []byte("\n"), 2)[0], &port); err != nil {
		t.Fatal(err)
	}
	if want := Sorted(rec.Vulnerabilities); !slices.Equal(port.Vulnerabilities, want) {
		t.Errorf("JSON lines: vulnerabilities = %+v, want every one with its product and scope, in reporting order, %+v", port.Vulnerabilities, want)
	}
	wantLines(t, lines.String(), `"product":"Example Server","scope":"client"`, `"scope":"module:mod_one,mod_two"`)
	if strings.Contains(lines.String(), `"scope":""`) || strings.Contains(lines.String(), `"product":""`) {
		t.Error("JSON lines: an empty product or scope must be left out")
	}

	var document bytes.Buffer
	if err := WriteReport(&document, FormatXML, report); err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(document.Bytes(), new(struct{})); err != nil {
		t.Fatalf("the XML does not parse: %v", err)
	}
	wantLines(t, document.String(),
		`<raad:vulnerability id="CVE-2099-5003" score="9.9" known_exploited="false" match="version" confirmed="false" product="Example Server" scope="client">`,
		`<raad:vulnerability id="CVE-2099-5002" score="9" known_exploited="false" match="version" confirmed="false" scope="module:mod_one,mod_two">`,
		`<raad:vulnerability id="CVE-2099-5001" score="2" known_exploited="false" match="version" confirmed="false">`,
	)

	text := textOf(t, report, TextOptions{})
	for _, v := range rec.Vulnerabilities {
		if !strings.Contains(text, v.ID) {
			t.Errorf("the text report dropped %s (scope %q)", v.ID, v.Scope)
		}
	}

	var hosts bytes.Buffer
	if err := WriteReport(&hosts, FormatGrep, report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hosts.String(), "CVE-") || strings.Contains(hosts.String(), ScopeClient) {
		t.Errorf("the line form carries no vulnerabilities:\n%s", hosts.String())
	}
}
