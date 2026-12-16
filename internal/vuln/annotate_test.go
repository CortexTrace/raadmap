package vuln

import (
	"slices"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// testTable is a small product identifier table for the annotation tests.
const testTable = `
dictionary:
  name: test
  url: https://example.org/dictionary
  checked: "2099-01-02"
products:
  - product: OpenSSH
    cpe: [a:openbsd:openssh]
  - product: Apache httpd
    cpe: [a:apache:http_server, a:example:older_name]
  - product: Example Server ($2 edition)
    cpe: [a:apache:http_server]
    editions: [$2]
  - product: HTTP server
    none: Names a protocol, not a product.
operating_systems:
  - os: Debian
    cpe: [o:debian:debian_linux]
  - os: Unix
    none: A family of systems, not one product.
`

// loadTestTable parses testTable.
func loadTestTable(t *testing.T) *cpe.Table {
	t.Helper()
	table, err := cpe.ParseTable([]byte(testTable))
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// TestAnnotateFillsRecords checks identifiers and vulnerabilities on a
// mixed set of records.
func TestAnnotateFillsRecords(t *testing.T) {
	ix, _, _ := buildIndex(t)
	records := []output.Record{
		{IP: "127.0.0.1", Port: 22, Product: "OpenSSH", Version: "9.6p1"},
		{IP: "127.0.0.1", Port: 8080, Product: "Apache httpd", Version: "2.4.49", OS: "Unix"},
		{IP: "127.0.0.1", Port: 80, Product: "Apache httpd"},
		{IP: "127.0.0.1", Port: 3000, Product: "HTTP server"},
		{IP: "127.0.0.1", Port: 9999, Product: "Something else", Version: "1.0"},
	}
	summary := Annotate(records, loadTestTable(t), ix, AnnotateOptions{})

	if want := []string{"cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"}; !slices.Equal(records[0].CPE, want) {
		t.Errorf("OpenSSH CPE = %v, want %v", records[0].CPE, want)
	}
	if want := []string{"CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10008", "CVE-2099-10007"}; !slices.Equal(vulnIDs(records[0].Vulnerabilities), want) {
		t.Errorf("OpenSSH vulnerabilities = %v, want %v", vulnIDs(records[0].Vulnerabilities), want)
	}
	if want := []string{"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "cpe:2.3:a:example:older_name:2.4.49:*:*:*:*:*:*:*"}; !slices.Equal(records[1].CPE, want) {
		t.Errorf("httpd CPE = %v, want %v", records[1].CPE, want)
	}
	if want := []string{"CVE-2099-20001", "CVE-2099-20002"}; !slices.Equal(vulnIDs(records[1].Vulnerabilities), want) {
		t.Errorf("httpd vulnerabilities = %v, want %v", vulnIDs(records[1].Vulnerabilities), want)
	}
	if want := []string{"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "cpe:2.3:a:example:older_name:*:*:*:*:*:*:*:*"}; !slices.Equal(records[2].CPE, want) {
		t.Errorf("httpd without a version: CPE = %v, want %v", records[2].CPE, want)
	}
	if len(records[2].Vulnerabilities) != 0 {
		t.Errorf("a product with no version must be given no vulnerabilities, got %v", vulnIDs(records[2].Vulnerabilities))
	}
	for _, i := range []int{3, 4} {
		if records[i].CPE != nil || records[i].Vulnerabilities != nil {
			t.Errorf("record %d (%s) must be left alone: %+v", i, records[i].Product, records[i])
		}
	}
	want := Summary{Identified: 3, Checked: 2, Matched: 2, Vulnerabilities: 6, KnownExploited: 2, Uncovered: []string{"a:example:older_name"}}
	if summary.Identified != want.Identified || summary.Checked != want.Checked || summary.Matched != want.Matched ||
		summary.Vulnerabilities != want.Vulnerabilities || summary.KnownExploited != want.KnownExploited ||
		summary.Truncated != 0 || !slices.Equal(summary.Uncovered, want.Uncovered) {
		t.Errorf("summary = %+v, want %+v", summary, want)
	}
	for _, r := range records {
		for _, v := range r.Vulnerabilities {
			if v.Match != output.MatchVersion || v.Confirmed {
				t.Errorf("%s on port %d: Match %q Confirmed %v", v.ID, r.Port, v.Match, v.Confirmed)
			}
		}
	}
}

// TestAnnotateUsesTheStatedSystem checks that a vulnerability published
// for one operating system is listed when another record for the same
// address states that system, and only for that address.
func TestAnnotateUsesTheStatedSystem(t *testing.T) {
	ix, _, _ := buildIndex(t)
	records := []output.Record{
		{IP: "127.0.0.1", Port: 22, Product: "OpenSSH", Version: "9.6p1"},
		{IP: "127.0.0.1", Port: 8080, Product: "Apache httpd", Version: "2.4.70", OS: "Debian"},
		{IP: "127.0.0.2", Port: 22, Product: "OpenSSH", Version: "9.6p1"},
		{IP: "127.0.0.3", Port: 22, Product: "OpenSSH", Version: "9.6p1", SSH: &output.SSHInfo{Distribution: "Debian"}},
	}
	Annotate(records, loadTestTable(t), ix, AnnotateOptions{})
	if !slices.Contains(vulnIDs(records[0].Vulnerabilities), "CVE-2099-10004") {
		t.Errorf("the Debian-only record must be listed for the address that states Debian: %v", vulnIDs(records[0].Vulnerabilities))
	}
	if slices.Contains(vulnIDs(records[2].Vulnerabilities), "CVE-2099-10004") {
		t.Errorf("the Debian-only record must not be listed for another address: %v", vulnIDs(records[2].Vulnerabilities))
	}
	if !slices.Contains(vulnIDs(records[3].Vulnerabilities), "CVE-2099-10004") {
		t.Errorf("the distribution an SSH server names must count: %v", vulnIDs(records[3].Vulnerabilities))
	}
}

// TestAnnotateUsesTheStatedEdition checks records published for one
// edition of a product: they are listed when the service states that
// edition in its name, and counted as left out otherwise.
func TestAnnotateUsesTheStatedEdition(t *testing.T) {
	ix, _, _ := buildIndex(t)
	records := []output.Record{
		{IP: "127.0.0.1", Port: 8080, Product: "Apache httpd", Version: "2.4.53"},
		{IP: "127.0.0.1", Port: 8081, Product: "Example Server (enterprise edition)", Version: "2.4.53"},
		{IP: "127.0.0.1", Port: 8082, Product: "Example Server (community edition)", Version: "2.4.56"},
	}
	summary := Annotate(records, loadTestTable(t), ix, AnnotateOptions{})
	want := [][]string{
		{"CVE-2099-20006", "CVE-2099-20002"},
		{"CVE-2099-20003", "CVE-2099-20005", "CVE-2099-20006", "CVE-2099-20002"},
		{"CVE-2099-20006", "CVE-2099-20002"},
	}
	for i, r := range records {
		if got := vulnIDs(r.Vulnerabilities); !slices.Equal(got, want[i]) {
			t.Errorf("%s: vulnerabilities = %v, want %v", r.Product, got, want[i])
		}
	}
	// Left out: three with no edition known, the plug-in for the
	// enterprise record, and the plug-in and two enterprise-only ones for
	// community.
	if summary.Conditional != 3+1+3 {
		t.Errorf("summary.Conditional = %d, want 7", summary.Conditional)
	}
}

// TestAnnotateLimitAndMissingParts checks the per-record limit and that a
// missing index or table is not an error.
func TestAnnotateLimitAndMissingParts(t *testing.T) {
	ix, _, _ := buildIndex(t)
	table := loadTestTable(t)
	limited := []output.Record{{IP: "127.0.0.1", Port: 22, Product: "OpenSSH", Version: "9.6p1"}}
	summary := Annotate(limited, table, ix, AnnotateOptions{Limit: 2})
	if len(limited[0].Vulnerabilities) != 2 || summary.Truncated != 1 {
		t.Errorf("limit 2: listed %d, truncated %d", len(limited[0].Vulnerabilities), summary.Truncated)
	}
	noIndex := []output.Record{{IP: "127.0.0.1", Port: 22, Product: "OpenSSH", Version: "9.6p1"}}
	summary = Annotate(noIndex, table, nil, AnnotateOptions{})
	if len(noIndex[0].CPE) != 1 || noIndex[0].Vulnerabilities != nil || summary.Identified != 1 || summary.Checked != 0 {
		t.Errorf("without an index only identifiers are filled: %+v, %+v", noIndex[0], summary)
	}
	noTable := []output.Record{{IP: "127.0.0.1", Port: 22, Product: "OpenSSH", Version: "9.6p1"}}
	if summary := Annotate(noTable, nil, ix, AnnotateOptions{}); noTable[0].CPE != nil || summary.Identified != 0 {
		t.Errorf("without a table nothing is filled: %+v", noTable[0])
	}
}

// TestAnnotateHosts checks the operating system identifiers on a host.
func TestAnnotateHosts(t *testing.T) {
	hosts := []output.Host{{IP: "127.0.0.1", OS: []string{"Debian", "Unix", "debian", "Plan 9"}}, {IP: "127.0.0.2"}}
	AnnotateHosts(hosts, loadTestTable(t))
	if want := []string{"cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*"}; !slices.Equal(hosts[0].OSCPE, want) {
		t.Errorf("OSCPE = %v, want %v", hosts[0].OSCPE, want)
	}
	if hosts[1].OSCPE != nil {
		t.Errorf("a host with no stated system gets no identifier: %v", hosts[1].OSCPE)
	}
	AnnotateHosts(hosts, nil)
}
