package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// These tests check what a finished scan says about a port beyond its
// product: the front server's identifiers and vulnerabilities, the stated
// operating system's identifier, and the scope of a vulnerability. Every
// record is invented and served by a stand-in on this machine.

// madeUp is one invented vulnerability record for the stand-in source.
type madeUp struct {
	// id is in the made-up range CVE-2099-....
	id string
	// score is the base score it is published with.
	score float64
	// description is the published description.
	description string
	// exploited marks the record as known to be exploited.
	exploited bool
	// onlyOn names the operating system the record is published for, as
	// "vendor:product", or several of them separated by spaces when it is
	// published for any one of them; empty for a record with no condition.
	onlyOn string
	// noRelease marks a record that names the product with no release, so
	// that no version can be held against it.
	noRelease bool
}

// Products the stand-in source holds records for.
var (
	productOpenSSH = cpe.ID{Part: cpe.PartApplication, Vendor: "openbsd", Product: "openssh"}
	productNginx   = cpe.ID{Part: cpe.PartApplication, Vendor: "f5", Product: "nginx"}
	productHTTPD   = cpe.ID{Part: cpe.PartApplication, Vendor: "apache", Product: "http_server"}
	productTomcat  = cpe.ID{Part: cpe.PartApplication, Vendor: "apache", Product: "tomcat"}
	productRedis   = cpe.ID{Part: cpe.PartApplication, Vendor: "redis", Product: "redis"}
)

// nvdPage writes the records as one page of the source's answer for a
// product, each affecting every release of it, or naming no release when
// the record says so. A record for one operating system, or for any one of
// several, is written the way the source publishes them: the product and
// the systems joined by AND, the systems not marked vulnerable.
func nvdPage(t *testing.T, product cpe.ID, records []madeUp) []byte {
	t.Helper()
	type object = map[string]any
	var list []object
	for _, r := range records {
		added := ""
		if r.exploited {
			added = "2099-01-03"
		}
		name := cpe.NewName(product, "", "").String()
		if r.noRelease {
			name = "cpe:2.3:" + product.String() + ":-:*:*:*:*:*:*:*"
		}
		affected := object{"operator": "OR", "cpeMatch": []object{{"vulnerable": true, "criteria": name}}}
		configuration := object{"nodes": []object{affected}}
		if r.onlyOn != "" {
			var systems []object
			for _, system := range strings.Fields(r.onlyOn) {
				systems = append(systems, object{"vulnerable": false, "criteria": "cpe:2.3:o:" + system + ":*:*:*:*:*:*:*:*"})
			}
			configuration = object{"operator": "AND", "nodes": []object{affected, {"operator": "OR", "cpeMatch": systems}}}
		}
		list = append(list, object{"cve": object{
			"id": r.id, "published": "2099-01-02T03:04:05.000", "vulnStatus": "Analyzed", "cisaExploitAdd": added,
			"descriptions": []object{{"lang": "en", "value": r.description}},
			"metrics": object{"cvssMetricV31": []object{{"type": "Primary",
				"cvssData": object{"baseScore": r.score, "baseSeverity": "HIGH"}}}},
			"configurations": []object{configuration},
		}})
	}
	page, err := json.Marshal(object{"resultsPerPage": len(list), "startIndex": 0, "totalResults": len(list),
		"timestamp": "2099-01-02T03:04:05.678", "vulnerabilities": list})
	if err != nil {
		t.Fatal(err)
	}
	return page
}

// localIndexOf builds a small real index from invented records, with a
// stand-in for the public source on this machine, and makes it the index
// scans in this test read.
func localIndexOf(t *testing.T, records map[cpe.ID][]madeUp) {
	t.Helper()
	var products []cpe.ID
	pages := map[string][]byte{}
	for product, list := range records {
		products = append(products, product)
		pages[cpe.NewName(product, "", "").String()] = nvdPage(t, product, list)
	}
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for name, page := range pages {
			if strings.HasPrefix(name, r.URL.Query().Get("virtualMatchString")) {
				w.Write(page)
				return
			}
		}
		w.Write([]byte(emptyPage))
	}))
	t.Cleanup(source.Close)
	dir := t.TempDir()
	_, err := vuln.Update(t.Context(), vuln.Options{Dir: dir, Products: products, WithoutKEV: true, WithoutEPSS: true,
		Endpoints: vuln.Endpoints{NVD: source.URL, KEV: source.URL, EPSS: source.URL}})
	if err != nil {
		t.Fatalf("building the test index: %v", err)
	}
	t.Setenv(vuln.DirEnv, dir)
}

// builtInMatcher is the matcher a scan uses: the built-in tables and the
// index the test built.
func builtInMatcher(t *testing.T) *matcher {
	t.Helper()
	table, err := cpe.Default()
	if err != nil {
		t.Fatal(err)
	}
	parts, err := components.Default()
	if err != nil {
		t.Fatal(err)
	}
	m := &matcher{table: table, parts: parts, now: time.Now}
	m.openIndex()
	if m.index == nil {
		t.Fatalf("the test index did not open: %s", m.indexFault)
	}
	return m
}

// TestScanListsClientSideVulnerabilitiesLast scans a stand-in SSH server and
// checks that the matches whose description names only client programs come
// after the others in the report, under the line that explains them, are
// counted apart, and are still in the JSON lines with their scope.
func TestScanListsClientSideVulnerabilitiesLast(t *testing.T) {
	localIndexOf(t, map[cpe.ID][]madeUp{productOpenSSH: {
		{id: "CVE-2099-60001", score: 9.4, description: "ssh in the suite before 10.4 can free memory twice when a server changes its key."},
		{id: "CVE-2099-60002", score: 7.5, description: "sshd in the suite before 10.4 mishandles a limit on sign-in attempts."},
		{id: "CVE-2099-60003", score: 5.9, description: "A flaw was found in the suite."},
		{id: "CVE-2099-60004", score: 8.1, description: "A file downloaded by scp may keep the wrong mode."},
	}})
	port := greeter(t, "SSH-2.0-OpenSSH_9.6p1\r\n")
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	got := scanLoopback("", "-p", port, "-oJ", path, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the report", flat(got.stdout),
		"Vulnerabilities (4 matched: 2 may apply to this service; 2 client-side or needing a module)",
		"Client-side: the published description of each names only client programs of the product",
		"Vulnerabilities: 4 matched (2 may apply to the services found; 2 client-side or needing a module)",
	)
	wantOrder := []string{"CVE-2099-60002", "CVE-2099-60003", "Client-side:", "CVE-2099-60001", "CVE-2099-60004"}
	var at []int
	for _, want := range wantOrder {
		at = append(at, strings.Index(got.stdout, want))
	}
	if slices.Contains(at, -1) || !slices.IsSorted(at) {
		t.Errorf("the report must list %v in that order, found at %v:\n%s", wantOrder, at, got.stdout)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recs := portRecords(t, string(data))
	if len(recs) != 1 {
		t.Fatalf("file holds %d port record(s), want 1", len(recs))
	}
	list, _ := recs[0]["vulnerabilities"].([]any)
	var scopes []string
	for _, item := range list {
		entry, _ := item.(map[string]any)
		scope, _ := entry["scope"].(string)
		scopes = append(scopes, scope)
		if _, named := entry["product"]; named {
			t.Errorf("a port that names one product must not name it on each entry: %v", entry)
		}
	}
	if want := []string{"", "", output.ScopeClient, output.ScopeClient}; !slices.Equal(scopes, want) {
		t.Errorf("the JSON line carries the scopes %q, want %q: every match kept, the client-side ones last", scopes, want)
	}
}

// TestMatcherAddsTheFrontServerAndTheStatedSystem checks, with the built-in
// tables, that a port behind a front server carries both products'
// identifiers and the front server's matches, each naming its product, and
// that a service which states its operating system carries that system's
// identifier.
func TestMatcherAddsTheFrontServerAndTheStatedSystem(t *testing.T) {
	localIndexOf(t, map[cpe.ID][]madeUp{productNginx: {
		{id: "CVE-2099-60010", score: 7.5, description: "A made-up fault in the example front server's request parser."},
		{id: "CVE-2099-60011", score: 9.1, description: "A made-up fault in the ngx_http_mp4_module module of the example front server."},
	}})
	report := &output.Report{Records: []output.Record{
		{IP: "127.0.0.1", Port: 443, State: output.StateOpen, Service: "http", Product: "Grafana", Version: "11.4.0",
			Via: &output.Via{Product: "nginx", Version: "1.27.5", FingerprintID: "nginx-server-header"}},
		{IP: "127.0.0.1", Port: 6379, State: output.StateOpen, Service: "redis", Product: "Redis", Version: "7.4.11", OS: "Linux"},
		{IP: "127.0.0.1", Port: 8080, State: output.StateOpen, Service: "http", Product: "Apache httpd", OS: "Debian"},
	}}
	builtInMatcher(t).annotate(report)

	behindProxy := report.Records[0]
	wantNames := []string{
		"cpe:2.3:a:grafana:grafana:11.4.0:*:*:*:*:*:*:*",
		"cpe:2.3:a:f5:nginx:1.27.5:*:*:*:*:*:*:*",
		"cpe:2.3:a:f5:nginx_open_source:1.27.5:*:*:*:*:*:*:*",
	}
	if !slices.Equal(behindProxy.CPE, wantNames) {
		t.Errorf("a port behind a front server: identifiers = %v, want the application's then the front server's, %v", behindProxy.CPE, wantNames)
	}
	list := behindProxy.Vulnerabilities
	if len(list) != 2 || list[0].ID != "CVE-2099-60010" || list[0].Product != "nginx" || list[0].Scope != "" {
		t.Fatalf("the front server's version must be matched and the entry must say it is for nginx: %+v", list)
	}
	if list[1].ID != "CVE-2099-60011" || list[1].Product != "nginx" || list[1].Scope != "module:ngx_http_mp4_module" {
		t.Errorf("a front server's match that needs a module must say so and come last, whatever its score: %+v", list[1])
	}
	if want := []string{"cpe:2.3:a:redis:redis:7.4.11:*:*:*:*:*:*:*", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}; !slices.Equal(report.Records[1].CPE, want) {
		t.Errorf("a service that states its system: identifiers = %v, want %v", report.Records[1].CPE, want)
	}
	if want := []string{"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*"}; !slices.Equal(report.Records[2].CPE, want) {
		t.Errorf("a product without a version on a stated system: identifiers = %v, want %v", report.Records[2].CPE, want)
	}
}

// TestABrokenComponentsTableStopsTheRun checks the two cases of a database
// directory given with -db: one with no components table uses the built-in
// table, and one whose table cannot be read stops the run before the scan.
func TestABrokenComponentsTableStopsTheRun(t *testing.T) {
	without := plan(t, "-p", "22", "127.0.0.1")
	without.DBDir = t.TempDir()
	m, err := newMatcher(without)
	if err != nil || m == nil || m.parts.Len() == 0 {
		t.Fatalf("matcher = %v, err = %v; want the built-in components table", m, err)
	}
	if _, found := m.parts.Product(productOpenSSH); !found {
		t.Error("the built-in table must have a row for OpenSSH")
	}
	broken := plan(t, "-p", "22", "127.0.0.1")
	broken.DBDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(broken.DBDir, components.FileName), []byte("{{{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newMatcher(broken); err == nil {
		t.Error("a components table that cannot be read must stop the run, not be skipped")
	}
}

// What crowdedIndex holds for the stand-in web server.
const (
	// crowdUnscoped records name no part of the server and score highest.
	crowdUnscoped = 60
	// crowdScoped records name an optional module and are not known to be
	// exploited.
	crowdScoped = 8
	// crowdTotal is every record: those, and the two known to be exploited.
	crowdTotal = crowdUnscoped + crowdScoped + 2
)

// crowdedIndex builds an index of a web server with more matches than the
// limit for one port. Its two known-exploited records name an optional
// module and score lowest, so on scope and score they would be cut.
func crowdedIndex(t *testing.T) {
	t.Helper()
	records := []madeUp{
		{id: "CVE-2099-70001", score: 3.0, description: "mod_rewrite in the example server maps a crafted URL to a file.", exploited: true},
		{id: "CVE-2099-70002", score: 2.0, description: "mod_proxy in the example server forwards a request to a chosen host.", exploited: true},
	}
	for i := range crowdUnscoped {
		records = append(records, madeUp{id: fmt.Sprintf("CVE-2099-71%03d", i), score: 9.5, description: "A made-up fault in the example server."})
	}
	for i := range crowdScoped {
		records = append(records, madeUp{id: fmt.Sprintf("CVE-2099-72%03d", i), score: 8.0, description: "mod_lua in the example server reads past a buffer."})
	}
	localIndexOf(t, map[cpe.ID][]madeUp{productHTTPD: records})
}

// webServer starts a loopback web server that names itself in its Server
// header, and returns its port.
func webServer(t *testing.T, server string) string {
	t.Helper()
	stand := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", server)
		w.Write([]byte("<html><head><title>It works</title></head></html>"))
	}))
	t.Cleanup(stand.Close)
	_, port, err := net.SplitHostPort(stand.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// TestScanNeverCutsAKnownExploitedMatch scans a stand-in web server that
// matches more records than the limit for one port, and checks that the two
// known-exploited matches, which are scoped and score lowest, are in the
// readable report, the JSON lines and the XML, and that each of the three
// and the closing note say entries were left out.
func TestScanNeverCutsAKnownExploitedMatch(t *testing.T) {
	crowdedIndex(t)
	port := webServer(t, "Apache/2.4.29 (Ubuntu)")
	dir := t.TempDir()
	linesPath, xmlPath := filepath.Join(dir, "scan.jsonl"), filepath.Join(dir, "scan.xml")
	got := scanLoopback("", "-p", port, "-oJ", linesPath, "-oX", xmlPath, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	lines, err := os.ReadFile(linesPath)
	if err != nil {
		t.Fatal(err)
	}
	document, err := os.ReadFile(xmlPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"CVE-2099-70001", "CVE-2099-70002"} {
		for format, out := range map[string]string{"readable report": got.stdout, "JSON lines": string(lines), "XML": string(document)} {
			if !strings.Contains(out, id) {
				t.Errorf("the %s lacks %s, which is known to be exploited:\n%s", format, id, got.stdout)
			}
		}
	}
	flat := strings.Join(strings.Fields(got.stdout), " ")
	wantAll(t, "the report", flat,
		fmt.Sprintf("Vulnerabilities (%d matched: %d may apply to this service; %d client-side or needing a module)", crowdTotal, crowdUnscoped, crowdScoped+2),
		"KNOWN EXPLOITED version match, not confirmed needs mod_rewrite",
		fmt.Sprintf("and %d more, %d of them client-side or needing a module; none of them is known to be exploited.", crowdTotal-output.DefaultMaxVulnerabilities, crowdScoped),
		fmt.Sprintf("The JSON lines, XML and HTML reports list %d of the %d;", vuln.DefaultLimit, crowdTotal),
		fmt.Sprintf("More than %d vulnerabilities matched on 1 port(s), so %d match(es) are not listed in the readable report, "+
			"the JSON lines, the XML or the HTML report, %d of them client-side or needing a module.",
			vuln.DefaultLimit, crowdTotal-vuln.DefaultLimit, crowdScoped),
		"Every match known to be exploited is listed, then the highest scores.",
		"Scan with --vuln-limit N for a longer list, or --vuln-limit 0 for every match.",
		fmt.Sprintf("Vulnerabilities: %d matched", crowdTotal),
		"2 known to be exploited",
	)
	recs := portRecords(t, string(lines))
	if len(recs) != 1 {
		t.Fatalf("file holds %d port record(s), want 1", len(recs))
	}
	listed, _ := recs[0]["vulnerabilities"].([]any)
	if matched, _ := recs[0]["vulnerabilities_matched"].(float64); len(listed) != vuln.DefaultLimit || int(matched) != crowdTotal {
		t.Errorf("the JSON line lists %d and says %v matched, want %d and %d", len(listed), recs[0]["vulnerabilities_matched"], vuln.DefaultLimit, crowdTotal)
	}
	wantAll(t, "the XML", string(document), fmt.Sprintf(`vulnerabilities_matched="%d" vulnerabilities_scoped="%d"`, crowdTotal, crowdScoped+2))
}

// listedIDs returns the identifiers of the vulnerabilities one port's JSON
// line lists, in order.
func listedIDs(t *testing.T, rec map[string]any) []string {
	t.Helper()
	list, _ := rec["vulnerabilities"].([]any)
	var ids []string
	for _, item := range list {
		entry, _ := item.(map[string]any)
		id, _ := entry["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

// TestVulnLimitSetsHowManyOnePortLists checks --vuln-limit on a port that
// matches more than the default limit: 0 lists every match and needs no
// note; a small limit lists the matches known to be exploited and then the
// highest scores, and the closing note names the limit and the option.
func TestVulnLimitSetsHowManyOnePortLists(t *testing.T) {
	crowdedIndex(t)
	port := webServer(t, "Apache/2.4.29 (Ubuntu)")

	all := scanToJSON("--vuln-limit", "0", "-p", port, "127.0.0.1")
	recs := portRecords(t, all.stdout)
	if all.code != exitOK || len(recs) != 1 {
		t.Fatalf("--vuln-limit 0: exit %d, %d record(s), stderr %q", all.code, len(recs), all.stderr)
	}
	if got := listedIDs(t, recs[0]); len(got) != crowdTotal {
		t.Errorf("--vuln-limit 0 lists %d, want every one of the %d matched", len(got), crowdTotal)
	}
	if report := scanLoopback("", "--vuln-limit", "0", "-p", port, "127.0.0.1").stdout; strings.Contains(report, "vulnerabilities matched on") {
		t.Errorf("--vuln-limit 0 left nothing out, yet the report says:\n%s", report)
	}

	const limit = 5
	dir := t.TempDir()
	linesPath, xmlPath := filepath.Join(dir, "scan.jsonl"), filepath.Join(dir, "scan.xml")
	few := scanLoopback("", "--vuln-limit", fmt.Sprint(limit), "-p", port, "-oJ", linesPath, "-oX", xmlPath, "127.0.0.1")
	if few.code != exitOK {
		t.Fatalf("--vuln-limit %d: exit %d: %s", limit, few.code, few.stderr)
	}
	lines, err := os.ReadFile(linesPath)
	if err != nil {
		t.Fatal(err)
	}
	document, err := os.ReadFile(xmlPath)
	if err != nil {
		t.Fatal(err)
	}
	got := listedIDs(t, portRecords(t, string(lines))[0])
	if len(got) != limit || !slices.Equal(got[:2], []string{"CVE-2099-70001", "CVE-2099-70002"}) {
		t.Errorf("--vuln-limit %d lists %v, want the two known to be exploited and three more", limit, got)
	}
	if elements := strings.Count(string(document), "<raad:vulnerability "); elements != limit {
		t.Errorf("--vuln-limit %d: the XML lists %d, want %d", limit, elements, limit)
	}
	flat := strings.Join(strings.Fields(few.stdout), " ")
	wantAll(t, "the report", flat,
		fmt.Sprintf("More than %d vulnerabilities matched on 1 port(s), so %d match(es) are not listed in the readable report, the JSON lines, the XML or the HTML report",
			limit, crowdTotal-limit),
		"Scan with --vuln-limit N for a longer list, or --vuln-limit 0 for every match.",
		fmt.Sprintf(`The JSON lines, XML and HTML reports list %d of the %d; scan with "--vuln-limit 0" for every one.`, limit, crowdTotal),
	)
}

// TestVulnLimitKeepsAScopedMatchOfAHighScore is the case the cut rule
// exists for: with room for two, the port lists the scoped match scored 9.8
// and one of the unscoped ones scored 5.9, never both unscoped ones.
func TestVulnLimitKeepsAScopedMatchOfAHighScore(t *testing.T) {
	localIndexOf(t, map[cpe.ID][]madeUp{productHTTPD: {
		{id: "CVE-2099-73001", score: 9.8, description: "mod_lua in the example server reads past a buffer."},
		{id: "CVE-2099-73002", score: 5.9, description: "A made-up fault in the example server."},
		{id: "CVE-2099-73003", score: 5.9, description: "Another made-up fault in the example server."},
	}})
	port := webServer(t, "Apache/2.4.29 (Ubuntu)")
	got := scanToJSON("--vuln-limit", "2", "-p", port, "127.0.0.1")
	recs := portRecords(t, got.stdout)
	if got.code != exitOK || len(recs) != 1 {
		t.Fatalf("exit %d, %d record(s), stderr %q", got.code, len(recs), got.stderr)
	}
	ids := listedIDs(t, recs[0])
	if len(ids) != 2 || ids[1] != "CVE-2099-73001" || !strings.HasPrefix(ids[0], "CVE-2099-7300") || ids[0] == ids[1] {
		t.Errorf("--vuln-limit 2 lists %v, want one unscoped 5.9 and then the scoped 9.8", ids)
	}
}

// TestVulnLimitIsRefusedWhenItIsNotANumber checks the option's value.
func TestVulnLimitIsRefusedWhenItIsNotANumber(t *testing.T) {
	for _, value := range []string{"-1", "many", ""} {
		if got := raadmap("", "--vuln-limit="+value, "127.0.0.1"); got.code == exitOK {
			t.Errorf("--vuln-limit=%q was accepted", value)
		}
	}
}

// conditionalIndex builds an index of an SSH server with one ordinary
// record and three published for one operating system each: two known to be
// exploited, for Alpine and for Windows, and one for Alpine that is not.
func conditionalIndex(t *testing.T) {
	t.Helper()
	localIndexOf(t, map[cpe.ID][]madeUp{productOpenSSH: {
		{id: "CVE-2099-74001", score: 8.1, description: "sshd in the suite skips a check with one C library.", exploited: true, onlyOn: "alpinelinux:alpine_linux"},
		{id: "CVE-2099-74002", score: 9.9, description: "sshd in the suite reads a wrong file with one C library.", onlyOn: "alpinelinux:alpine_linux"},
		{id: "CVE-2099-74003", score: 7.0, description: "sshd in the suite accepts a crafted path on one system.", exploited: true, onlyOn: "microsoft:windows"},
		{id: "CVE-2099-74004", score: 5.0, description: "sshd in the suite mishandles a limit on sign-in attempts."},
	}})
}

// scanOutputs scans loopback ports (one, or several separated by commas) and
// returns the readable report, the JSON lines and the XML of the same scan.
func scanOutputs(t *testing.T, ports string) (text, lines, document string) {
	t.Helper()
	dir := t.TempDir()
	linesPath, xmlPath := filepath.Join(dir, "scan.jsonl"), filepath.Join(dir, "scan.xml")
	got := scanLoopback("", "-p", ports, "-oJ", linesPath, "-oX", xmlPath, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	rawLines, err := os.ReadFile(linesPath)
	if err != nil {
		t.Fatal(err)
	}
	rawDocument, err := os.ReadFile(xmlPath)
	if err != nil {
		t.Fatal(err)
	}
	return got.stdout, string(rawLines), string(rawDocument)
}

// flat returns a readable report with its line breaks and indents taken
// out, so that a sentence the report wrapped is still found whole.
func flat(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// TestScanListsAKnownExploitedMatchWithItsCondition takes a conditional
// record end to end. A stand-in SSH server states no operating system, and
// the index holds records published for one system only. The two known to
// be exploited are in the readable report, the JSON lines and the XML, each
// with its condition, and are counted as known exploited; the one that is
// not known to be exploited is left out and counted, and the note says that
// none of those left out is known to be exploited.
func TestScanListsAKnownExploitedMatchWithItsCondition(t *testing.T) {
	conditionalIndex(t)
	text, lines, document := scanOutputs(t, greeter(t, "SSH-2.0-OpenSSH_9.6p1\r\n"))
	const onAlpine = "applies only on Alpine, which this scan did not establish"
	const onWindows = "applies only on Windows, which this scan did not establish"

	wantAll(t, "the report", text,
		"Vulnerabilities (3 may apply)",
		"CVE-2099-74001  high  8.1  KNOWN EXPLOITED  version match, not confirmed\n          Condition: "+onAlpine+".\n",
		"CVE-2099-74003  high  7.0  KNOWN EXPLOITED  version match, not confirmed\n          Condition: "+onWindows+".\n",
		"CVE-2099-74004  high  5.0  version match, not confirmed\n          Published",
	)
	wantAll(t, "the report", strings.Join(strings.Fields(text), " "),
		"Vulnerabilities: 3 may apply, 2 known to be exploited; 3 not confirmed by a test.",
		"Note: Listed all the same: 2 match(es) known to be exploited, each published under a condition the scan did not establish; "+
			`the "Condition" line under each says which.`,
		"Note: The report leaves out 1 record(s): each is published for one edition or build of a product or only together with another product, "+
			"which the scan did not establish, or names no release. None of them is known to be exploited: one that is would be listed with its condition.",
	)
	wantAll(t, "the JSON lines", lines,
		`"id":"CVE-2099-74001","severity":"high","score":8.1,"known_exploited":true,`, `"condition":"`+onAlpine+`"`,
		`"id":"CVE-2099-74003","severity":"high","score":7,"known_exploited":true,`, `"condition":"`+onWindows+`"`,
		`"vulnerabilities_matched":3`)
	wantAll(t, "the XML", document,
		`<raad:vulnerability id="CVE-2099-74001" severity="high" score="8.1" known_exploited="true"`, `condition="`+onAlpine+`"`,
		`<raad:vulnerability id="CVE-2099-74003" severity="high" score="7" known_exploited="true"`, `condition="`+onWindows+`"`,
		`vulnerabilities_matched="3"`)
	for format, out := range map[string]string{"readable report": text, "JSON lines": lines, "XML": document} {
		if strings.Contains(out, "CVE-2099-74002") {
			t.Errorf("the %s lists CVE-2099-74002, a conditional record that is not known to be exploited", format)
		}
		if strings.Contains(out, "ruled out") {
			t.Errorf("the %s speaks of a record ruled out, yet the scan established no system", format)
		}
	}
	if got := listedIDs(t, portRecords(t, lines)[0]); !slices.Equal(got, []string{"CVE-2099-74001", "CVE-2099-74003", "CVE-2099-74004"}) {
		t.Errorf("the JSON line lists %v, want the two known to be exploited first, then the ordinary one", got)
	}
}

// TestScanListsARecordItsOwnPortRuledOut checks the other side: an SSH
// server that states Debian. The record published for Windows is ruled out.
// It is known to be exploited, so it is not absent: the readable report,
// the JSON lines and the XML list it apart from the matches, with its
// condition and with the port's own statement as what ruled it out, and no
// count of matches holds it. The record for Alpine stays a match with its
// condition, because one Linux distribution does not rule out another, and
// the record for Alpine that is not known to be exploited is left out. The
// port's JSON line and its XML element count both: one left out, one ruled
// out.
func TestScanListsARecordItsOwnPortRuledOut(t *testing.T) {
	conditionalIndex(t)
	text, lines, document := scanOutputs(t, greeter(t, "SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n"))
	for format, out := range map[string]string{"readable report": text, "JSON lines": lines, "XML": document} {
		if !strings.Contains(out, "CVE-2099-74001") || !strings.Contains(out, "applies only on Alpine, which this scan did not establish") {
			t.Errorf("the %s lacks CVE-2099-74001 with its condition:\n%s", format, out)
		}
	}
	const byThisPort = "the service on this port states Debian"
	wantAll(t, "the report", flat(text),
		"Vulnerabilities (2 may apply; 1 ruled out, known to be exploited)",
		"CVE-2099-74003 high 7.0 KNOWN EXPLOITED Condition: applies only on Windows; ruled out because "+byThisPort+".",
		"Vulnerabilities: 2 may apply, 1 known to be exploited; 2 not confirmed by a test; 1 ruled out, known to be exploited.",
		"Note: The scan ruled out 1 record(s): each is published only for an operating system of another family than the address's own services state; "+
			`1 of them known to be exploited, each listed under its port after "Ruled out:" with the condition and what ruled it out, and counted with no match.`,
	)
	wantAll(t, "the JSON lines", lines,
		`"vulnerabilities_matched":2,"conditional":1,"ruled_out":[{"id":"CVE-2099-74003","severity":"high","score":7,"known_exploited":true,`,
		`"condition":"applies only on Windows","ruled_out_by":"`+byThisPort+`"}],"ruled_out_total":1,"ruled_out_known_exploited":1`)
	wantAll(t, "the XML", document,
		`vulnerabilities_matched="2" conditional="1" ruled_out_total="1" ruled_out_known_exploited="1"`,
		`<raad:ruled_out id="CVE-2099-74003" severity="high" score="7" known_exploited="true"`,
		`condition="applies only on Windows" ruled_out_by="`+byThisPort+`"></raad:ruled_out>`)
	if got := listedIDs(t, portRecords(t, lines)[0]); !slices.Equal(got, []string{"CVE-2099-74001", "CVE-2099-74004"}) {
		t.Errorf("the JSON line lists %v as matches, want the record for Alpine and the ordinary one, without the one ruled out", got)
	}
}

// errorPageServer starts a loopback web server that answers every request
// with the error page of a servlet container, which names its version, and
// returns its port.
func errorPageServer(t *testing.T, version string) string {
	t.Helper()
	stand := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<html><body><h1>HTTP Status 404</h1><h3>Apache Tomcat/" + version + "</h3></body></html>"))
	}))
	t.Cleanup(stand.Close)
	_, port, err := net.SplitHostPort(stand.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// keyValueServer starts a loopback listener that answers the INFO command
// the way a key-value store does, naming its version and no operating
// system, and returns its port.
func keyValueServer(t *testing.T, version string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go answerInfo(c, version)
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// answerInfo reads one client's lines until one asks for INFO, answers it
// and closes.
func answerInfo(c net.Conn, version string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	lines := bufio.NewReader(c)
	for {
		line, err := lines.ReadString('\n')
		if err != nil {
			return
		}
		if strings.Contains(strings.ToUpper(line), "INFO") {
			body := "# Server\r\nredis_version:" + version + "\r\nredis_mode:standalone\r\n"
			fmt.Fprintf(c, "$%d\r\n%s\r\n", len(body), body)
			return
		}
	}
}

// portOf returns the JSON line of the port with this number.
func portOf(t *testing.T, lines, port string) map[string]any {
	t.Helper()
	for _, rec := range portRecords(t, lines) {
		if fmt.Sprint(rec["port"]) == port {
			return rec
		}
	}
	t.Fatalf("the JSON lines have no record for port %s:\n%s", port, lines)
	return nil
}

// ruledOutOf returns, from a port's JSON line, each entry ruled out by its
// identifier.
func ruledOutOf(t *testing.T, rec map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	list, _ := rec["ruled_out"].([]any)
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("an entry of ruled_out is not an object: %v", item)
		}
		out[fmt.Sprint(entry["id"])] = entry
	}
	return out
}

// TestScanListsARecordAnotherPortRuledOut takes a record another port
// rules out through a scan, end to end. An SSH server on one port states
// Debian; a servlet container on another port of the address states no
// system. A record of the container that is known to be exploited is
// published for Windows only, so the scan rules it out by what the SSH
// port states. It must not vanish:
// the readable report, the JSON lines and the XML list it under the
// container's port, apart from the matches, with the condition and with the
// SSH port named as what ruled it out; no count of matches or of known
// exploited holds it. The record of the same kind that is not known to be
// exploited is counted and listed nowhere.
func TestScanListsARecordAnotherPortRuledOut(t *testing.T) {
	localIndexOf(t, map[cpe.ID][]madeUp{productTomcat: {
		{id: "CVE-2099-75001", score: 8.1, description: "The container accepts an upload on one system.", exploited: true, onlyOn: "microsoft:windows"},
		{id: "CVE-2099-75002", score: 9.9, description: "The container reads a short name on one system.", onlyOn: "microsoft:windows"},
		{id: "CVE-2099-75003", score: 9.8, description: "The container mishandles a connector.", exploited: true},
		{id: "CVE-2099-75004", score: 5.0, description: "The container mishandles a header."},
	}})
	sshPort := greeter(t, "SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n")
	webPort := errorPageServer(t, "7.0.70")
	text, lines, document := scanOutputs(t, sshPort+","+webPort)
	const condition = "applies only on Windows"
	bySSH := "port " + sshPort + " of this address states Debian"

	wantAll(t, "the report", flat(text),
		"Apache Tomcat 7.0.70",
		"Vulnerabilities (2 may apply; 1 ruled out, known to be exploited)",
		"CVE-2099-75001 high 8.1 KNOWN EXPLOITED Condition: "+condition+"; ruled out because "+bySSH+".",
		"Vulnerabilities: 2 may apply, 1 known to be exploited; 2 not confirmed by a test; 1 ruled out, known to be exploited.",
		"Note: The scan ruled out 2 record(s): each is published only for an operating system of another family than the address's own services state; "+
			"1 of them known to be exploited, each listed under its port",
	)
	web := portOf(t, lines, webPort)
	if got := listedIDs(t, web); !slices.Equal(got, []string{"CVE-2099-75003", "CVE-2099-75004"}) {
		t.Errorf("the container's JSON line lists %v as matches, want the two ordinary records only", got)
	}
	entry := ruledOutOf(t, web)["CVE-2099-75001"]
	if entry["condition"] != condition || entry["ruled_out_by"] != bySSH || entry["known_exploited"] != true {
		t.Errorf("the container's JSON line: ruled_out = %v, want CVE-2099-75001 with %q and %q", web["ruled_out"], condition, bySSH)
	}
	if web["vulnerabilities_matched"] != float64(2) || web["ruled_out_known_exploited"] != float64(1) {
		t.Errorf("the container's JSON line counts %v matched and %v ruled out, want 2 and 1", web["vulnerabilities_matched"], web["ruled_out_known_exploited"])
	}
	if web["ruled_out_total"] != float64(2) {
		t.Errorf("the container's JSON line counts %v ruled out in all, want 2: the one listed and the one that is not known to be exploited", web["ruled_out_total"])
	}
	wantAll(t, "the XML", document,
		`vulnerabilities_matched="2" ruled_out_total="2" ruled_out_known_exploited="1"`,
		`<raad:ruled_out id="CVE-2099-75001" severity="high" score="8.1" known_exploited="true"`,
		`condition="`+condition+`" ruled_out_by="`+bySSH+`"></raad:ruled_out>`)
	for format, out := range map[string]string{"readable report": text, "JSON lines": lines, "XML": document} {
		if strings.Contains(out, "CVE-2099-75002") {
			t.Errorf("the %s lists CVE-2099-75002, which was ruled out and is not known to be exploited", format)
		}
	}
}

// TestScanListsWhatAWebServersSystemRuledOut takes two more records
// through a scan, end to end. A web server states Windows in its Server
// header; beside it on the address are a key-value store and an SSH server
// that state no system. The store's record, published for two Debian-based
// systems with no release named, and the SSH server's, published for
// Alpine, are both known to be exploited and both ruled out by the web
// server's statement. Each is listed under its own port in every format,
// with the web server's port named, and the store's port, which nothing
// matched, still gets its heading and its list.
func TestScanListsWhatAWebServersSystemRuledOut(t *testing.T) {
	localIndexOf(t, map[cpe.ID][]madeUp{
		productRedis: {{id: "CVE-2099-76001", score: 10, description: "A packaging fault lets a script leave its sandbox.",
			exploited: true, noRelease: true, onlyOn: "canonical:ubuntu_linux debian:debian_linux"}},
		productOpenSSH: {
			{id: "CVE-2099-76002", score: 8.1, description: "sshd in the suite skips a check with one C library.", exploited: true, onlyOn: "alpinelinux:alpine_linux"},
			{id: "CVE-2099-76003", score: 5.0, description: "sshd in the suite mishandles a limit on sign-in attempts."},
		},
	})
	webPort := webServer(t, "Apache/2.4.29 (Win64)")
	storePort := keyValueServer(t, "7.4.11")
	sshPort := greeter(t, "SSH-2.0-OpenSSH_9.6p1\r\n")
	text, lines, document := scanOutputs(t, strings.Join([]string{webPort, storePort, sshPort}, ","))
	byWeb := "port " + webPort + " of this address states Win64 (Windows)"
	const (
		storeCondition = "applies only on Ubuntu or Debian; the record names no release of the product, so the version was not compared"
		sshCondition   = "applies only on Alpine"
	)

	wantAll(t, "the report", flat(text),
		"Redis 7.4.11",
		"Vulnerabilities (0 may apply; 1 ruled out, known to be exploited)",
		"CVE-2099-76001 high 10.0 KNOWN EXPLOITED Condition: "+storeCondition+"; ruled out because "+byWeb+".",
		"Vulnerabilities (1 may apply; 1 ruled out, known to be exploited)",
		"CVE-2099-76002 high 8.1 KNOWN EXPLOITED Condition: "+sshCondition+"; ruled out because "+byWeb+".",
		"Vulnerabilities: 1 may apply, 0 known to be exploited; 1 not confirmed by a test; 2 ruled out, known to be exploited.",
		"Note: The scan ruled out 2 record(s):",
		"2 of them known to be exploited, each listed under its port",
	)
	store, ssh := portOf(t, lines, storePort), portOf(t, lines, sshPort)
	if entry := ruledOutOf(t, store)["CVE-2099-76001"]; entry["condition"] != storeCondition || entry["ruled_out_by"] != byWeb {
		t.Errorf("the store's JSON line: ruled_out = %v, want CVE-2099-76001 with %q and %q", store["ruled_out"], storeCondition, byWeb)
	}
	if _, hasMatches := store["vulnerabilities"]; hasMatches || store["ruled_out_known_exploited"] != float64(1) {
		t.Errorf("the store's JSON line must list no match and count 1 record ruled out: %v", store)
	}
	if entry := ruledOutOf(t, ssh)["CVE-2099-76002"]; entry["condition"] != sshCondition || entry["ruled_out_by"] != byWeb {
		t.Errorf("the SSH server's JSON line: ruled_out = %v, want CVE-2099-76002 with %q and %q", ssh["ruled_out"], sshCondition, byWeb)
	}
	if got := listedIDs(t, ssh); !slices.Equal(got, []string{"CVE-2099-76003"}) {
		t.Errorf("the SSH server's JSON line lists %v as matches, want the ordinary record only", got)
	}
	wantAll(t, "the XML", document,
		`<raad:ruled_out id="CVE-2099-76001" severity="high" score="10" known_exploited="true"`,
		`condition="`+storeCondition+`" ruled_out_by="`+byWeb+`"></raad:ruled_out>`,
		`<raad:ruled_out id="CVE-2099-76002" severity="high" score="8.1" known_exploited="true"`,
		`condition="`+sshCondition+`" ruled_out_by="`+byWeb+`"></raad:ruled_out>`)
	if got := strings.Count(document, `ruled_out_known_exploited="1"`); got != 2 {
		t.Errorf("the XML counts a record ruled out on %d ports, want 2", got)
	}
}
