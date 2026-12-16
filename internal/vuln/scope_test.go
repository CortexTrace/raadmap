package vuln

import (
	"maps"
	"slices"
	"testing"

	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/output"
)

// The records below are invented: their identifiers are in the made-up
// range, and their descriptions only name a product's parts the way
// published descriptions do.

// scopeRecords is a small index of one product whose records name different
// parts of it. The two highest scores belong to client-side records, which
// is the case the scope exists for.
var scopeRecords = map[string]record{
	"CVE-2099-30001": {Score: 9.4, Severity: "critical", Summary: "ssh in the suite before 10.4 can free memory twice."},
	"CVE-2099-30002": {Score: 8.1, Severity: "high", Summary: "A file downloaded by scp may keep the wrong mode."},
	"CVE-2099-30003": {Score: 7.5, Severity: "high", Summary: "sshd in the suite mishandles a limit on sign-in attempts."},
	"CVE-2099-30004": {Score: 6.5, Severity: "medium", Summary: "In sshd and ssh, a packet length is not checked."},
	"CVE-2099-30005": {Score: 5.9, Severity: "medium", Summary: "A flaw was found in the suite."},
	"CVE-2099-30006": {Score: 3.3, Severity: "low", Exploited: true, Summary: "In ssh-keygen, certificates could carry a wrong expiry time."},
}

// moduleRecords is a small index of a web server whose records name its
// modules, its core and its benchmarking program, whose two-letter name the
// table leaves out.
var moduleRecords = map[string]record{
	"CVE-2099-40001": {Score: 9.8, Severity: "critical", Summary: "A race in the server's mod_http2 can lead to code execution."},
	"CVE-2099-40002": {Score: 5.3, Severity: "medium", Summary: "Faulty input validation in the core of the server splits responses."},
	"CVE-2099-40003": {Score: 9.1, Severity: "critical", Summary: "Buffer overflows in the benchmark program (ab.c) crash it."},
	"CVE-2099-40004": {Score: 4.0, Severity: "medium", Summary: "mod_status in the server shows a page to any host."},
	"CVE-2099-40005": {Score: 7.4, Severity: "high", Summary: "mod_ssl in the server accepts a renegotiation it should refuse."},
}

// memoryIndex builds an opened index that holds a copy of the given records
// for one product, each affecting every release. The copy keeps a test that
// adds to its index from changing the records another test reads.
func memoryIndex(productID string, records map[string]record) *Index {
	ix := &Index{covered: map[string]bool{productID: true}}
	ix.data.Records = maps.Clone(records)
	ix.data.Products = map[string][]applicability{}
	for id := range records {
		ix.data.Products[productID] = append(ix.data.Products[productID], applicability{ID: id, Criteria: []Criterion{{}}})
	}
	return ix
}

// builtInComponents loads the components table compiled into the binary.
func builtInComponents(t *testing.T) *components.Table {
	t.Helper()
	parts, err := components.Default()
	if err != nil {
		t.Fatal(err)
	}
	return parts
}

// scopesOf lists the scope of each vulnerability, in order.
func scopesOf(list []output.Vulnerability) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, v.Scope)
	}
	return out
}

// TestLookupGivesScopeAndListsScopedLast checks that a match whose
// description names only client programs is marked and moved after the
// others, whatever its score; that the one known to be exploited leads the
// list although it is client-side and scores lowest; and that none is
// dropped.
func TestLookupGivesScopeAndListsScopedLast(t *testing.T) {
	ix := memoryIndex(idOpenSSH.String(), scopeRecords)
	query := Query{CPE: cpeOpenSSH, Version: "9.6p1", Components: builtInComponents(t)}
	result, err := ix.Lookup(query)
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{"CVE-2099-30006", "CVE-2099-30003", "CVE-2099-30004", "CVE-2099-30005", "CVE-2099-30001", "CVE-2099-30002"}
	if got := vulnIDs(result.Vulnerabilities); !slices.Equal(got, wantOrder) {
		t.Errorf("order = %v, want %v (known-exploited first, then the server's own, then client-side, each by score)", got, wantOrder)
	}
	wantScopes := []string{output.ScopeClient, "", "", "", output.ScopeClient, output.ScopeClient}
	if got := scopesOf(result.Vulnerabilities); !slices.Equal(got, wantScopes) {
		t.Errorf("scopes = %q, want %q", got, wantScopes)
	}
	if result.Total != len(scopeRecords) || result.Scoped != 3 || result.KnownExploited != 1 {
		t.Errorf("Total %d, Scoped %d, KnownExploited %d; want %d, 3 and 1", result.Total, result.Scoped, result.KnownExploited, len(scopeRecords))
	}
}

// TestLookupWithoutComponentsIsUnchanged checks that without the table no
// match carries a scope and the order is by score alone, as before.
func TestLookupWithoutComponentsIsUnchanged(t *testing.T) {
	ix := memoryIndex(idOpenSSH.String(), scopeRecords)
	result, err := ix.Lookup(Query{CPE: cpeOpenSSH, Version: "9.6p1"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CVE-2099-30006", "CVE-2099-30001", "CVE-2099-30002", "CVE-2099-30003", "CVE-2099-30004", "CVE-2099-30005"}
	if got := vulnIDs(result.Vulnerabilities); !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
	if result.Scoped != 0 || slices.ContainsFunc(result.Vulnerabilities, func(v output.Vulnerability) bool { return v.Scope != "" }) {
		t.Errorf("without a components table nothing may carry a scope: %q", scopesOf(result.Vulnerabilities))
	}
}

// TestLookupOfAProductWithNoRowIsUnchanged checks that the table changes
// nothing for a product it has no row for, even when a description names
// another product's programs.
func TestLookupOfAProductWithNoRowIsUnchanged(t *testing.T) {
	ix := memoryIndex(idNoRecords.String(), scopeRecords)
	result, err := ix.Lookup(Query{CPE: "cpe:2.3:a:example:nothing", Version: "1.0", Components: builtInComponents(t)})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != len(scopeRecords) || result.Scoped != 0 || result.Vulnerabilities[0].ID != "CVE-2099-30006" {
		t.Errorf("a product with no row: Total %d, Scoped %d, first %s", result.Total, result.Scoped, result.Vulnerabilities[0].ID)
	}
}

// TestLimitKeepsTheHighestScores checks that when a limit cuts the list, it
// keeps the match known to be exploited, although it is client-side and
// scores lowest, and then the highest scores whatever their scope: the two
// client-side matches scored 9.4 and 8.1 are kept before the server's own
// scored 6.5 and 5.9. What is kept is still listed in reporting order.
func TestLimitKeepsTheHighestScores(t *testing.T) {
	ix := memoryIndex(idOpenSSH.String(), scopeRecords)
	result, err := ix.Lookup(Query{CPE: cpeOpenSSH, Version: "9.6p1", Components: builtInComponents(t), Limit: 4})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CVE-2099-30006", "CVE-2099-30003", "CVE-2099-30001", "CVE-2099-30002"}
	if got := vulnIDs(result.Vulnerabilities); !slices.Equal(got, want) {
		t.Errorf("with a limit of 4: %v, want %v", got, want)
	}
	if result.Total != len(scopeRecords) || result.Scoped != 3 {
		t.Errorf("the counts must be of every match, not of those listed: Total %d, Scoped %d", result.Total, result.Scoped)
	}
}

// TestLookupModuleScope checks a web server's records. A fault in an
// optional module comes after the others although it scores highest. One in
// a module the project documents as loaded by default is given no scope,
// like one in the core, and so is one that names no listed part.
func TestLookupModuleScope(t *testing.T) {
	ix := memoryIndex(idHTTPD.String(), moduleRecords)
	result, err := ix.Lookup(Query{CPE: cpeHTTPD, Version: "2.4.69", Components: builtInComponents(t)})
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{"CVE-2099-40003", "CVE-2099-40002", "CVE-2099-40004", "CVE-2099-40001", "CVE-2099-40005"}
	if got := vulnIDs(result.Vulnerabilities); !slices.Equal(got, wantIDs) {
		t.Errorf("order = %v, want %v", got, wantIDs)
	}
	if got, want := scopesOf(result.Vulnerabilities), []string{"", "", "", "module:mod_http2", "module:mod_ssl"}; !slices.Equal(got, want) {
		t.Errorf("scopes = %q, want %q", got, want)
	}
}

// unstatedRecords is a small index of a web server whose records name a
// module the project gives no default for (its page says "Experimental"),
// alone and beside an optional module, and the optional module alone.
var unstatedRecords = map[string]record{
	"CVE-2099-41001": {Score: 8.8, Severity: "high", Summary: "mod_md and mod_ssl in the server mishandle a renewed certificate."},
	"CVE-2099-41002": {Score: 7.4, Severity: "high", Summary: "mod_ssl in the server accepts a renegotiation it should refuse."},
	"CVE-2099-41003": {Score: 6.1, Severity: "medium", Summary: "mod_md in the server mishandles a challenge when it renews a certificate."},
}

// TestLookupKeepsAModuleOfUnstatedDefaultInTheMainList checks the matcher's
// answer for a description that names a module of unstated default. Beside
// an optional module it withholds that module's scope, so the match is
// listed with those that may apply to the service and is not counted as
// scoped; alone it gives no scope; and the optional module alone still
// gives its own.
func TestLookupKeepsAModuleOfUnstatedDefaultInTheMainList(t *testing.T) {
	ix := memoryIndex(idHTTPD.String(), unstatedRecords)
	result, err := ix.Lookup(Query{CPE: cpeHTTPD, Version: "2.4.69", Components: builtInComponents(t)})
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{"CVE-2099-41001", "CVE-2099-41003", "CVE-2099-41002"}
	if got := vulnIDs(result.Vulnerabilities); !slices.Equal(got, wantIDs) {
		t.Errorf("order = %v, want %v (the two with no scope by score, then the one that needs a module)", got, wantIDs)
	}
	if got, want := scopesOf(result.Vulnerabilities), []string{"", "", "module:mod_ssl"}; !slices.Equal(got, want) {
		t.Errorf("scopes = %q, want %q", got, want)
	}
	if result.Total != len(unstatedRecords) || result.Scoped != 1 {
		t.Errorf("Total %d, Scoped %d; want %d and 1", result.Total, result.Scoped, len(unstatedRecords))
	}
}

// TestAnnotateCarriesScope checks that a scan's records get the scope too,
// and that the summary counts it.
func TestAnnotateCarriesScope(t *testing.T) {
	ix := memoryIndex(idOpenSSH.String(), scopeRecords)
	records := []output.Record{{IP: "127.0.0.1", Port: 22, Product: "OpenSSH", Version: "9.6p1"}}
	summary := Annotate(records, loadTestTable(t), ix, AnnotateOptions{Components: builtInComponents(t)})
	listed := records[0].Vulnerabilities
	if len(listed) != len(scopeRecords) || summary.Vulnerabilities != len(scopeRecords) || summary.Scoped != 3 {
		t.Fatalf("listed %d, summary %+v; want all %d listed and 3 scoped", len(listed), summary, len(scopeRecords))
	}
	if listed[0].ID != "CVE-2099-30006" || listed[1].ID != "CVE-2099-30003" || listed[1].Scope != "" || listed[len(listed)-1].Scope != output.ScopeClient {
		t.Errorf("first %s, second %s (scope %q), last scope %q", listed[0].ID, listed[1].ID, listed[1].Scope, listed[len(listed)-1].Scope)
	}
	if got := records[0]; got.VulnerabilitiesMatched != len(scopeRecords) || got.VulnerabilitiesScoped != 3 {
		t.Errorf("the record says %d matched and %d scoped, want %d and 3", got.VulnerabilitiesMatched, got.VulnerabilitiesScoped, len(scopeRecords))
	}
	if summary.Truncated != 0 || summary.Omitted != 0 || summary.OmittedScoped != 0 {
		t.Errorf("nothing was cut, yet the summary says %+v", summary)
	}
	for _, v := range listed {
		if v.Product != "" {
			t.Errorf("%s: a port that names one product must not name it on each entry, got %q", v.ID, v.Product)
		}
	}
}
