package vuln

import (
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// These tests hold the matcher to the rule for a record it rules out: one
// that is known to be exploited is never absent from the answer. It is
// listed apart from the matches (Result.RuledOutListed) with its condition
// and with what ruled it out, and no count of matches holds it. They use
// the invented records of condition_test.go.

// Conditions of the invented records, as a ruled-out entry states them.
const (
	onlyOnWindows = "applies only on Windows"
	onlyOnAlpine  = "applies only on Alpine"
	// onlyOnDebianBased is the condition of the record that names two
	// systems and no release.
	onlyOnDebianBased = "applies only on Ubuntu or Debian; the record names no release of the product, so the version was not compared"
)

// ruledOutByID maps each entry ruled out to itself, by identifier, and fails
// when an identifier is listed twice.
func ruledOutByID(t *testing.T, list []output.RuledOut) map[string]output.RuledOut {
	t.Helper()
	out := map[string]output.RuledOut{}
	for _, r := range list {
		if _, twice := out[r.ID]; twice {
			t.Errorf("%s is listed twice among the records ruled out", r.ID)
		}
		out[r.ID] = r
	}
	return out
}

// TestNoKnownExploitedRecordIsEverAbsent checks the rule under every kind of
// query the conditional records meet: each record known to be exploited is
// either among the matches or among the records ruled out, never both and
// never neither; and a record ruled out that is not known to be exploited
// is in neither list.
func TestNoKnownExploitedRecordIsEverAbsent(t *testing.T) {
	queries := map[string]func(q *Query){
		"nothing known":       nil,
		"on Debian":           func(q *Query) { q.Platforms = []string{platformDebian} },
		"on Windows":          func(q *Query) { q.Platforms = []string{platformWindows} },
		"on Windows, limit 1": func(q *Query) { q.Platforms, q.Limit = []string{platformWindows}, 1 },
		"on an unlisted one":  func(q *Query) { q.Platforms = []string{platformUnlisted} },
		"enterprise edition":  func(q *Query) { q.Editions = []string{"enterprise"} },
		"without a table":     func(q *Query) { q.Table, q.Platforms = nil, []string{platformDebian} },
	}
	for name, change := range queries {
		result := conditionalLookup(t, change)
		matched := conditionsOf(result.Vulnerabilities)
		ruledOut := ruledOutByID(t, result.RuledOutListed)
		if len(ruledOut) != result.RuledOutKnownExploited {
			t.Errorf("%s: %d records are listed as ruled out, yet the result counts %d", name, len(ruledOut), result.RuledOutKnownExploited)
		}
		for _, c := range conditionalCases {
			_, isMatch := matched[c.id]
			entry, isRuledOut := ruledOut[c.id]
			switch {
			case c.exploited && isMatch == isRuledOut:
				t.Errorf("%s: %s is known to be exploited; among the matches: %v, among the records ruled out: %v; want exactly one",
					name, c.id, isMatch, isRuledOut)
			case !c.exploited && isRuledOut:
				t.Errorf("%s: %s is listed as ruled out although it is not known to be exploited", name, c.id)
			}
			if isRuledOut && (!entry.KnownExploited || entry.Condition == "" || entry.RuledOutBy == "") {
				t.Errorf("%s: the entry ruled out %+v must say that it is known to be exploited, its condition and what ruled it out", name, entry)
			}
		}
	}
}

// TestARuledOutKnownExploitedRecordIsListedApart holds the matcher to a
// record that must not vanish. On a system of another family the record
// published for Windows only is ruled out: it is not a match and is counted
// with none, and because it is known to be exploited it is listed apart
// with its condition and with what ruled it out. The record of the same
// kind that is not known to be exploited is counted and listed nowhere.
func TestARuledOutKnownExploitedRecordIsListedApart(t *testing.T) {
	onDebian := conditionalLookup(t, func(q *Query) {
		q.Platforms = []string{platformDebian}
		q.Sources = []Source{{Platform: platformDebian, System: "Debian", Port: 22}}
	})
	ruledOut := ruledOutByID(t, onDebian.RuledOutListed)
	want := output.RuledOut{ID: "CVE-2099-80004", Severity: "high", Score: 9.0, KnownExploited: true, Summary: "A made-up fault.",
		Condition: onlyOnWindows, RuledOutBy: "port 22 of this address states Debian"}
	if got := ruledOut["CVE-2099-80004"]; got != want || len(ruledOut) != 1 {
		t.Errorf("ruled out on Debian = %+v, want only %+v", onDebian.RuledOutListed, want)
	}
	// Six records are known to be exploited; one is ruled out, so five are
	// matches, with the one ordinary match beside them.
	if onDebian.KnownExploited != conditionalExploited-1 || onDebian.Total != conditionalExploited {
		t.Errorf("on Debian: %d matched, %d of them known to be exploited; the record ruled out must be in neither count",
			onDebian.Total, onDebian.KnownExploited)
	}
	if onDebian.RuledOut != 2 || onDebian.RuledOutKnownExploited != 1 {
		t.Errorf("on Debian: ruled out %d, %d of them known to be exploited; want 2 and 1", onDebian.RuledOut, onDebian.RuledOutKnownExploited)
	}

	onWindows := conditionalLookup(t, func(q *Query) {
		q.Platforms = []string{platformWindows}
		q.Sources = []Source{{Platform: platformWindows, System: "Win64", Port: 80}}
	})
	ruledOut = ruledOutByID(t, onWindows.RuledOutListed)
	for id, condition := range map[string]string{"CVE-2099-80001": onlyOnAlpine, "CVE-2099-80003": onlyOnDebianBased} {
		got := ruledOut[id]
		if got.Condition != condition || got.RuledOutBy != "port 80 of this address states Win64 (Windows)" {
			t.Errorf("on Windows, %s is ruled out with %q because %q; want %q because of port 80", id, got.Condition, got.RuledOutBy, condition)
		}
	}
	if got := []string{onWindows.RuledOutListed[0].ID, onWindows.RuledOutListed[1].ID}; !slices.Equal(got, []string{"CVE-2099-80003", "CVE-2099-80001"}) {
		t.Errorf("the records ruled out are in the order %v, want the highest score first", got)
	}
}

// TestNoLimitShortensTheRecordsRuledOut checks that a limit on the matches
// leaves every record ruled out in the answer.
func TestNoLimitShortensTheRecordsRuledOut(t *testing.T) {
	result := conditionalLookup(t, func(q *Query) { q.Platforms, q.Limit = []string{platformWindows}, 1 })
	if len(result.RuledOutListed) != 2 {
		t.Errorf("with a limit of 1, %d records are listed as ruled out, want both", len(result.RuledOutListed))
	}
}

// TestRulingEvidenceSaysWhoStatedTheSystem checks the words a ruling gives
// as its evidence: the query's own port, another port of the address, the
// command line, or the query alone when nothing says who; the systems one
// speaker states are joined; and a long list of speakers is counted.
func TestRulingEvidenceSaysWhoStatedTheSystem(t *testing.T) {
	table := builtInIdentifiers(t)
	const linux = "o:linux:linux_kernel"
	cases := []struct {
		name      string
		platforms []string
		sources   []Source
		want      string
	}{
		{"another port", []string{platformDebian},
			[]Source{{Platform: platformDebian, System: "Debian", Port: 22}},
			"port 22 of this address states Debian"},
		{"the port itself", []string{platformDebian},
			[]Source{{Platform: platformDebian, System: "Debian", Port: 22, Own: true}},
			"the service on this port states Debian"},
		{"the port itself before another that says the same", []string{platformDebian},
			[]Source{{Platform: platformDebian, System: "Debian", Port: 22}, {Platform: platformDebian, System: "Debian", Port: 2222, Own: true}},
			"the service on this port states Debian"},
		{"one port states two systems", []string{linux, platformDebian},
			[]Source{{Platform: linux, System: "Linux", Port: 22}, {Platform: platformDebian, System: "Debian", Port: 22}},
			"port 22 of this address states Linux and Debian"},
		{"two ports, the port itself first", []string{platformDebian, linux},
			[]Source{{Platform: platformDebian, System: "Debian", Port: 22}, {Platform: linux, System: "Linux", Port: 6379, Own: true}},
			"the service on this port states Linux and port 22 of this address states Debian"},
		{"named on the command line", []string{platformDebian},
			[]Source{{Platform: platformDebian, System: "Debian"}},
			"-os names Debian"},
		{"nothing says who", []string{platformDebian}, nil,
			"the query names Debian"},
		{"a system stated under a name of the service's own", []string{platformWindows},
			[]Source{{Platform: platformWindows, System: "Win64", Port: 80}},
			"port 80 of this address states Win64 (Windows)"},
		{"the same, named on the command line", []string{platformWindows},
			[]Source{{Platform: platformWindows, System: "Win32"}},
			"-os names Win32 (Windows)"},
		{"the same, beside a system stated under the table's name", []string{platformWindows, platformDebian},
			[]Source{{Platform: platformWindows, System: "Win64", Port: 80, Own: true}, {Platform: platformDebian, System: "Debian", Port: 22}},
			"the service on this port states Win64 (Windows) and port 22 of this address states Debian"},
		{"two ports state one system under two names, and it is named once", []string{platformWindows},
			[]Source{{Platform: platformWindows, System: "Win64", Port: 80}, {Platform: platformWindows, System: "Windows", Port: 445}},
			"port 80 of this address states Win64 (Windows)"},
		{"the table's own name, whatever its case", []string{platformWindows},
			[]Source{{Platform: platformWindows, System: "windows", Port: 445}},
			"port 445 of this address states windows"},
		{"a system of no known family is not evidence", []string{platformUnlisted, platformDebian},
			[]Source{{Platform: platformUnlisted, System: "Rare", Port: 1}, {Platform: platformDebian, System: "Debian", Port: 22}},
			"port 22 of this address states Debian"},
		{"more speakers than are named", []string{platformDebian, linux, platformUbuntu, platformAlpine, "o:centos:centos", "o:fedoraproject:fedora"},
			[]Source{{Platform: platformDebian, System: "Debian", Port: 1}, {Platform: linux, System: "Linux", Port: 2},
				{Platform: platformUbuntu, System: "Ubuntu", Port: 3}, {Platform: platformAlpine, System: "Alpine", Port: 4},
				{Platform: "o:centos:centos", System: "CentOS", Port: 5}, {Platform: "o:fedoraproject:fedora", System: "Fedora", Port: 6}},
			"port 1 of this address states Debian, port 2 of this address states Linux, port 3 of this address states Ubuntu, " +
				"port 4 of this address states Alpine and 2 more of its ports state further systems"},
	}
	for _, c := range cases {
		facts := known{platforms: toSet(c.platforms), order: c.platforms, sources: c.sources, table: table}
		if got := facts.rulingEvidence(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestScanSaysWhichPortRuledARecordOut checks the scan's side. Two SSH
// servers answer on one address; only the one on port 22 states its system.
// The record for Windows is ruled out on both ports, and each port's entry
// says who stated the system: the port itself, or port 22 of the address.
// Neither port counts the record among its matches, the summary counts it
// as ruled out and not as known exploited, and the readable report, the
// JSON lines and the XML all carry it. Each port also says how many records
// were ruled out for it in all and how many were left out, the summary's
// counts are the sums of the ports', and the JSON lines and the XML carry
// the same figures.
func TestScanSaysWhichPortRuledARecordOut(t *testing.T) {
	ix := conditionalIndex(idOpenSSH.String())
	server := func(port int) output.Record {
		return output.Record{Host: "127.0.0.1", IP: "127.0.0.1", Port: port, Protocol: output.ProtocolTCP,
			State: output.StateOpen, Service: "ssh", Product: "OpenSSH", Version: "9.6p1"}
	}
	// Out of port order on purpose: the evidence must not depend on it.
	records := []output.Record{server(2222), server(22)}
	records[1].SSH = &output.SSHInfo{Distribution: "Debian"}
	summary := Annotate(records, builtInIdentifiers(t), ix, AnnotateOptions{})

	wantBy := map[int]string{22: "the service on this port states Debian", 2222: "port 22 of this address states Debian"}
	// For each port: the two records for Windows are ruled out, one of
	// them known to be exploited, and three more are left out (for Alpine,
	// for one edition, and with no release named).
	const ruledOutEach, leftOutEach = 2, 3
	for _, rec := range records {
		if len(rec.RuledOut) != 1 || rec.RuledOutKnownExploited != 1 {
			t.Fatalf("port %d lists %d records ruled out and counts %d, want 1 and 1", rec.Port, len(rec.RuledOut), rec.RuledOutKnownExploited)
		}
		if rec.RuledOutTotal != ruledOutEach || rec.Conditional != leftOutEach {
			t.Errorf("port %d counts %d ruled out in all and %d left out, want %d and %d",
				rec.Port, rec.RuledOutTotal, rec.Conditional, ruledOutEach, leftOutEach)
		}
		got := rec.RuledOut[0]
		if got.ID != "CVE-2099-80004" || got.Condition != onlyOnWindows || got.RuledOutBy != wantBy[rec.Port] {
			t.Errorf("port %d: ruled out %+v, want CVE-2099-80004, %q, %q", rec.Port, got, onlyOnWindows, wantBy[rec.Port])
		}
		if _, isMatch := conditionsOf(rec.Vulnerabilities)["CVE-2099-80004"]; isMatch || rec.VulnerabilitiesMatched != conditionalExploited {
			t.Errorf("port %d counts %d matches and lists the record ruled out among them: %v", rec.Port, rec.VulnerabilitiesMatched, isMatch)
		}
	}
	// On each port: five known-exploited matches and the ordinary one.
	if summary.KnownExploited != 2*(conditionalExploited-1) || summary.Vulnerabilities != 2*conditionalExploited {
		t.Errorf("summary: %d listed, %d known to be exploited; the records ruled out must be in neither", summary.Vulnerabilities, summary.KnownExploited)
	}
	if summary.RuledOut != 4 || summary.RuledOutKnownExploited != 2 {
		t.Errorf("summary: ruled out %d, %d of them known to be exploited; want 4 and 2", summary.RuledOut, summary.RuledOutKnownExploited)
	}
	if summary.RuledOut != len(records)*ruledOutEach || summary.Conditional != len(records)*leftOutEach {
		t.Errorf("summary: ruled out %d and left out %d, want the sums of the ports' counts, %d and %d",
			summary.RuledOut, summary.Conditional, len(records)*ruledOutEach, len(records)*leftOutEach)
	}

	report := output.Report{Records: records, Stats: output.Stats{Hosts: 1, Ports: 2, Open: 2,
		HostDetails: []output.Host{{IP: "127.0.0.1", Up: true, Open: 2}}}}
	wanted := map[string][]string{
		// The readable report wraps its lines, so it is read with the
		// line breaks and indents taken out.
		output.FormatText: {
			"(6 may apply; 1 ruled out, known to be exploited)",
			"CVE-2099-80004 high 9.0 KNOWN EXPLOITED Condition: " + onlyOnWindows + "; ruled out because port 22 of this address states Debian. A made-up fault.",
			"CVE-2099-80004 high 9.0 KNOWN EXPLOITED Condition: " + onlyOnWindows + "; ruled out because the service on this port states Debian. A made-up fault.",
			"10 known to be exploited; 12 not confirmed by a test; 2 ruled out, known to be exploited.",
		},
		output.FormatJSONLines: {
			`"ruled_out":[{"id":"CVE-2099-80004","severity":"high","score":9,"known_exploited":true,"summary":"A made-up fault.",` +
				`"condition":"` + onlyOnWindows + `","ruled_out_by":"port 22 of this address states Debian"}],` +
				`"ruled_out_total":2,"ruled_out_known_exploited":1`,
			`"ruled_out_by":"the service on this port states Debian"`,
			`"vulnerabilities_matched":6,"conditional":3,"ruled_out":[`,
		},
		output.FormatXML: {
			`<raad:ruled_out id="CVE-2099-80004" severity="high" score="9" known_exploited="true" summary="A made-up fault." ` +
				`condition="` + onlyOnWindows + `" ruled_out_by="port 22 of this address states Debian"></raad:ruled_out>`,
			`conditional="3" ruled_out_total="2" ruled_out_known_exploited="1">`,
			// The scan's totals: the sums over its two ports.
			`conditional="6" ruled_out_total="4" ruled_out_known_exploited="2"></raad:totals>`,
		},
	}
	for format, wants := range wanted {
		out := rendered(t, format, report)
		if format == output.FormatText {
			out = strings.Join(strings.Fields(out), " ")
		}
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("the %s output lacks %q:\n%s", format, want, out)
			}
		}
		if strings.Contains(out, "CVE-2099-81003") {
			t.Errorf("the %s output lists CVE-2099-81003, which was ruled out and is not known to be exploited", format)
		}
	}
}

// TestARuledOutRecordSaysWhichProductOfThePort checks a port that names two
// products: an entry ruled out says which of them it is for, as a match
// does.
func TestARuledOutRecordSaysWhichProductOfThePort(t *testing.T) {
	ix := conditionalIndex(idOpenSSH.String())
	records := []output.Record{{Host: "127.0.0.1", IP: "127.0.0.1", Port: 443, Protocol: output.ProtocolTCP,
		State: output.StateOpen, Service: "http", Product: "Grafana", Version: "11.4.0", OS: "Linux",
		Via: &output.Via{Product: "OpenSSH", Version: "9.6p1"}}}
	Annotate(records, builtInIdentifiers(t), ix, AnnotateOptions{})
	if got := records[0].RuledOut; len(got) != 1 || got[0].Product != "OpenSSH" || got[0].RuledOutBy != "the service on this port states Linux" {
		t.Errorf("ruled out = %+v, want the one record for Windows, marked as for OpenSSH and ruled out by the port's own statement", got)
	}
}
