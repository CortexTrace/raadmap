package vuln

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// The fixtures in testdata are written by hand in the layouts the sources
// document, and hold no real records: every identifier is in the made-up
// range CVE-2099-..., and every description, score and range is invented.
//
//   - testdata/nvd/<product>.json is one answer of the NVD vulnerability
//     API, version 2.0, for one product; the test server cuts its
//     "vulnerabilities" list into pages.
//   - testdata/kev.json is the CISA catalogue of known exploited
//     vulnerabilities, as its published JSON schema describes it.
//   - testdata/epss.csv is the EPSS daily scores table; the test server
//     compresses it with gzip, as the real file is served.

// Paths the test server answers on.
const (
	nvdPath  = "/rest/json/cves/2.0"
	kevPath  = "/feeds/known_exploited_vulnerabilities.json"
	epssPath = "/epss_scores-current.csv.gz"
)

// testPageSize is how many records the test server puts on one page, small
// enough that the fixtures need more than one page.
const testPageSize = 3

// Products the fixtures cover.
var (
	idOpenSSH = cpe.ID{Part: cpe.PartApplication, Vendor: "openbsd", Product: "openssh"}
	idHTTPD   = cpe.ID{Part: cpe.PartApplication, Vendor: "apache", Product: "http_server"}
	// idNoRecords is a product the fixtures hold nothing for.
	idNoRecords = cpe.ID{Part: cpe.PartApplication, Vendor: "example", Product: "nothing"}
)

// sources is a local stand-in for the three public sources.
type sources struct {
	// server is the listener, on loopback.
	server *httptest.Server
	// mu guards the fields below.
	mu sync.Mutex
	// requests lists every request path with its query, in order.
	requests []string
	// keys lists the API key header of every request, in order.
	keys []string
	// fail maps a path, or a product identifier, to the status the server
	// answers with instead of the fixture. Zero means answer normally.
	fail map[string]int
}

// newSources starts the stand-in server; it stops with the test.
func newSources(t *testing.T) *sources {
	t.Helper()
	s := &sources{fail: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc(nvdPath, func(w http.ResponseWriter, r *http.Request) { s.serveNVD(t, w, r) })
	mux.HandleFunc(kevPath, func(w http.ResponseWriter, r *http.Request) {
		if s.note(w, r, kevPath) {
			w.Write(fixture(t, "kev.json"))
		}
	})
	mux.HandleFunc(epssPath, func(w http.ResponseWriter, r *http.Request) {
		if s.note(w, r, epssPath) {
			w.Write(gzipped(t, fixture(t, "epss.csv")))
		}
	})
	s.server = httptest.NewServer(mux)
	t.Cleanup(s.server.Close)
	return s
}

// endpoints returns the stand-in's addresses.
func (s *sources) endpoints() Endpoints {
	return Endpoints{NVD: s.server.URL + nvdPath, KEV: s.server.URL + kevPath, EPSS: s.server.URL + epssPath}
}

// note records a request and applies any failure set for key. It reports
// whether the handler should go on to answer.
func (s *sources) note(w http.ResponseWriter, r *http.Request, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.URL.RequestURI())
	s.keys = append(s.keys, r.Header.Get(apiKeyHeader))
	if status := s.fail[key]; status != 0 {
		w.Header().Set(messageHeader, "made-up refusal")
		w.WriteHeader(status)
		return false
	}
	return true
}

// setFail makes the server answer key with status; zero clears it.
func (s *sources) setFail(key string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail[key] = status
}

// count returns how many requests so far contain fragment.
func (s *sources) count(fragment string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.requests {
		if strings.Contains(r, fragment) {
			n++
		}
	}
	return n
}

// serveNVD answers one page of one product's records from its fixture, or
// an empty page for a product with no fixture.
func (s *sources) serveNVD(t *testing.T, w http.ResponseWriter, r *http.Request) {
	match := r.URL.Query().Get("virtualMatchString")
	product := strings.TrimPrefix(match, cpe.Prefix)
	if !s.note(w, r, product) {
		return
	}
	if !r.URL.Query().Has("noRejected") {
		t.Errorf("request %s does not ask to leave out rejected records", r.URL.RequestURI())
	}
	var page struct {
		ResultsPerPage  int               `json:"resultsPerPage"`
		StartIndex      int               `json:"startIndex"`
		TotalResults    int               `json:"totalResults"`
		Format          string            `json:"format"`
		Version         string            `json:"version"`
		Timestamp       string            `json:"timestamp"`
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	page.Format, page.Version, page.Timestamp = "NVD_CVE", "2.0", "2099-01-02T03:04:05.678"
	raw, err := os.ReadFile(filepath.Join("testdata", "nvd", strings.ReplaceAll(product, ":", "_")+".json"))
	if err == nil {
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Errorf("fixture for %s: %v", product, err)
		}
	}
	all := page.Vulnerabilities
	start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	start = min(max(start, 0), len(all))
	end := min(start+testPageSize, len(all))
	page.Vulnerabilities = all[start:end]
	page.StartIndex, page.ResultsPerPage, page.TotalResults = start, end-start, len(all)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(page)
}

// fixture reads one file from testdata.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// gzipped compresses data.
func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// testProducts is the product list the update tests build an index for.
func testProducts() []cpe.ID {
	return []cpe.ID{idOpenSSH, idHTTPD, idNoRecords}
}

// buildIndex runs one update against the stand-in and opens the result.
func buildIndex(t *testing.T) (*Index, *sources, string) {
	t.Helper()
	s := newSources(t)
	dir := t.TempDir()
	if _, err := Update(t.Context(), Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints()}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	ix, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return ix, s, dir
}

// vulnIDs lists the identifiers of a result, in order.
func vulnIDs(list []output.Vulnerability) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, v.ID)
	}
	return out
}
