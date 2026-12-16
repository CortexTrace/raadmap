package vuln

import (
	"slices"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// Identifiers the annotation tests expect.
const (
	nameHTTPD2449  = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
	nameOlder2449  = "cpe:2.3:a:example:older_name:2.4.49:*:*:*:*:*:*:*"
	nameHTTPDAny   = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
	nameOlderAny   = "cpe:2.3:a:example:older_name:*:*:*:*:*:*:*:*"
	nameOpenSSH96  = "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"
	nameDebianAny  = "cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*"
	productHTTPD   = "Apache httpd"
	productOpenSSH = "OpenSSH"
)

// productsOf lists the product each vulnerability is for, in order.
func productsOf(list []output.Vulnerability) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, v.Product)
	}
	return out
}

// TestAnnotateFrontServer checks a record whose answer came through a front
// server: the front server's identifiers join the record's, its version is
// matched like the application's, and every vulnerability says which of the
// two products it is for.
func TestAnnotateFrontServer(t *testing.T) {
	ix, _, _ := buildIndex(t)
	records := []output.Record{
		// An application the table knows, behind a front server it knows.
		{IP: "127.0.0.1", Port: 443, Product: productOpenSSH, Version: "9.6p1",
			Via: &output.Via{Product: productHTTPD, Version: "2.4.49"}},
		// An application the table does not know, behind the same server.
		{IP: "127.0.0.1", Port: 8443, Product: "Something else", Version: "1.0",
			Via: &output.Via{Product: productHTTPD, Version: "2.4.49"}},
		// A front server that stated no version: identifiers only.
		{IP: "127.0.0.1", Port: 8080, Product: productOpenSSH, Version: "9.6p1", Via: &output.Via{Product: productHTTPD}},
		// A front server the table does not know.
		{IP: "127.0.0.1", Port: 8081, Product: productOpenSSH, Version: "9.6p1", Via: &output.Via{Product: "Unknown proxy", Version: "3"}},
	}
	summary := Annotate(records, loadTestTable(t), ix, AnnotateOptions{})

	both := records[0]
	if want := []string{nameOpenSSH96, nameHTTPD2449, nameOlder2449}; !slices.Equal(both.CPE, want) {
		t.Errorf("application and front server: CPE = %v, want %v", both.CPE, want)
	}
	// The two known to be exploited lead, one of each product.
	wantIDs := []string{"CVE-2099-10001", "CVE-2099-20001", "CVE-2099-10002", "CVE-2099-10008", "CVE-2099-10007", "CVE-2099-20002"}
	if got := vulnIDs(both.Vulnerabilities); !slices.Equal(got, wantIDs) {
		t.Errorf("application and front server: vulnerabilities = %v, want %v (both products, one order)", got, wantIDs)
	}
	wantProducts := []string{productOpenSSH, productHTTPD, productOpenSSH, productOpenSSH, productOpenSSH, productHTTPD}
	if got := productsOf(both.Vulnerabilities); !slices.Equal(got, wantProducts) {
		t.Errorf("application and front server: products = %q, want %q", got, wantProducts)
	}

	behind := records[1]
	if want := []string{nameHTTPD2449, nameOlder2449}; !slices.Equal(behind.CPE, want) {
		t.Errorf("unknown application: CPE = %v, want the front server's %v", behind.CPE, want)
	}
	if got, want := vulnIDs(behind.Vulnerabilities), []string{"CVE-2099-20001", "CVE-2099-20002"}; !slices.Equal(got, want) {
		t.Errorf("unknown application: vulnerabilities = %v, want the front server's %v", got, want)
	}
	if got, want := productsOf(behind.Vulnerabilities), []string{productHTTPD, productHTTPD}; !slices.Equal(got, want) {
		t.Errorf("unknown application: products = %q, want %q", got, want)
	}

	if want := []string{nameOpenSSH96, nameHTTPDAny, nameOlderAny}; !slices.Equal(records[2].CPE, want) {
		t.Errorf("front server without a version: CPE = %v, want %v", records[2].CPE, want)
	}
	if got := productsOf(records[2].Vulnerabilities); len(got) != 4 || slices.Contains(got, productHTTPD) || slices.Contains(got, "") {
		t.Errorf("front server without a version: only the application is matched, and named: %q", got)
	}
	if want := []string{nameOpenSSH96}; !slices.Equal(records[3].CPE, want) {
		t.Errorf("unknown front server: CPE = %v, want %v", records[3].CPE, want)
	}
	if got := productsOf(records[3].Vulnerabilities); len(got) != 4 || slices.ContainsFunc(got, func(p string) bool { return p != productOpenSSH }) {
		t.Errorf("unknown front server: the port still names two products, so each entry names its own: %q", got)
	}
	if summary.Identified != 4 || summary.Checked != 4 || summary.Matched != 4 || summary.Vulnerabilities != 6+2+4+4 {
		t.Errorf("summary = %+v", summary)
	}
}

// TestAnnotateFrontServerSharesOneLimit checks that the limit applies to
// the port, not to each product on it, and that the cut is counted.
func TestAnnotateFrontServerSharesOneLimit(t *testing.T) {
	ix, _, _ := buildIndex(t)
	records := []output.Record{{IP: "127.0.0.1", Port: 443, Product: productOpenSSH, Version: "9.6p1",
		Via: &output.Via{Product: productHTTPD, Version: "2.4.49"}}}
	summary := Annotate(records, loadTestTable(t), ix, AnnotateOptions{Limit: 3})
	if got, want := vulnIDs(records[0].Vulnerabilities), []string{"CVE-2099-10001", "CVE-2099-20001", "CVE-2099-10002"}; !slices.Equal(got, want) {
		t.Errorf("limit 3 over two products: %v, want the three most pressing of both, %v", got, want)
	}
	if summary.Truncated != 1 || summary.Vulnerabilities != 3 {
		t.Errorf("summary = %+v, want one truncated record listing 3", summary)
	}
}

// TestAnnotateStatedSystem checks that the operating system a service
// states gives the record that system's identifier, after the product's,
// and that a record is given one even when its product has none.
func TestAnnotateStatedSystem(t *testing.T) {
	records := []output.Record{
		{IP: "127.0.0.1", Port: 80, Product: productHTTPD, Version: "2.4.49", OS: "Debian"},
		{IP: "127.0.0.1", Port: 3000, Product: "HTTP server", OS: "Debian 12"},
		{IP: "127.0.0.1", Port: 6379, OS: "debian"},
		{IP: "127.0.0.1", Port: 8080, Product: productHTTPD, OS: "Unix"},
		{IP: "127.0.0.1", Port: 9000, Product: "HTTP server", OS: "Plan 9"},
	}
	summary := Annotate(records, loadTestTable(t), nil, AnnotateOptions{})
	want := [][]string{
		{nameHTTPD2449, nameOlder2449, nameDebianAny},
		{nameDebianAny},
		{nameDebianAny},
		{nameHTTPDAny, nameOlderAny},
		nil,
	}
	for i, r := range records {
		if !slices.Equal(r.CPE, want[i]) {
			t.Errorf("port %d (%s on %q): CPE = %v, want %v", r.Port, r.Product, r.OS, r.CPE, want[i])
		}
	}
	if summary.Identified != 4 {
		t.Errorf("summary.Identified = %d, want 4: every record given an identifier counts", summary.Identified)
	}
	// The host carries the same identifier, from the same table.
	hosts := []output.Host{{IP: "127.0.0.1", OS: []string{"Debian"}}}
	AnnotateHosts(hosts, loadTestTable(t))
	if !slices.Equal(hosts[0].OSCPE, []string{nameDebianAny}) {
		t.Errorf("the host's identifier %v must equal the record's %s", hosts[0].OSCPE, nameDebianAny)
	}
}
