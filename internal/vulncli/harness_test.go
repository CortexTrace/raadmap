package vulncli

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// The tests read the hand-written fixtures of the vuln package (see
// ../vuln/sources_test.go for what they are) through a local stand-in for
// the three sources.

// fixtureDir is where the vuln package keeps its fixtures.
var fixtureDir = filepath.Join("..", "vuln", "testdata")

// testKey is a made-up API key; the tests check it is never printed.
const testKey = "made-up-key-0123456789"

// testTable is the product identifier table the tests give with -db.
const testTable = `dictionary:
  name: test
  url: https://example.org/dictionary
  checked: "2099-01-02"
products:
  - product: OpenSSH
    cpe: [a:openbsd:openssh]
  - product: Apache httpd
    cpe: [a:apache:http_server]
  - product: Example Server ($2 edition)
    cpe: [a:apache:http_server]
    editions: [$2]
  - product: HTTP server
    none: Names a protocol, not a product.
operating_systems:
  - os: Debian
    cpe: [o:debian:debian_linux]
`

// harness is one test's surroundings: a stand-in server, a database folder
// holding testTable, an index folder and captured output.
type harness struct {
	t *testing.T
	// env is handed to run.
	env env
	// stdout and stderr capture the command's output.
	stdout, stderr bytes.Buffer
	// dbDir and indexDir are the folders given with -db and -dir.
	dbDir, indexDir string
	// keys lists the API key header of every request the server saw.
	keys []string
}

// newHarness builds the surroundings and starts the stand-in server.
func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, dbDir: t.TempDir(), indexDir: filepath.Join(t.TempDir(), "index")}
	if err := os.WriteFile(filepath.Join(h.dbDir, cpe.FileName), []byte(testTable), 0o644); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		h.keys = append(h.keys, r.Header.Get("apiKey"))
		product := strings.TrimPrefix(r.URL.Query().Get("virtualMatchString"), cpe.Prefix)
		raw, err := os.ReadFile(filepath.Join(fixtureDir, "nvd", strings.ReplaceAll(product, ":", "_")+".json"))
		if err != nil {
			raw = []byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`)
		}
		w.Write(raw)
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		h.keys = append(h.keys, r.Header.Get("apiKey"))
		w.Write(h.read("kev.json"))
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		h.keys = append(h.keys, r.Header.Get("apiKey"))
		zw := gzip.NewWriter(w)
		zw.Write(h.read("epss.csv"))
		zw.Close()
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	h.env = env{
		stdout:    &h.stdout,
		stderr:    &h.stderr,
		getenv:    func(string) string { return "" },
		now:       time.Now,
		endpoints: vuln.Endpoints{NVD: server.URL + "/nvd", KEV: server.URL + "/kev", EPSS: server.URL + "/epss"},
	}
	return h
}

// read returns one fixture file.
func (h *harness) read(name string) []byte {
	raw, err := os.ReadFile(filepath.Join(fixtureDir, name))
	if err != nil {
		h.t.Fatal(err)
	}
	return raw
}

// run executes one command and returns its exit status, clearing the
// captured output first.
func (h *harness) run(args ...string) int {
	h.stdout.Reset()
	h.stderr.Reset()
	return run(context.Background(), args, h.env)
}

// update builds the index and fails the test if that does not work.
func (h *harness) update() {
	h.t.Helper()
	if status := h.run("update", "-dir", h.indexDir, "-db", h.dbDir); status != ExitOK {
		h.t.Fatalf("update exited %d: %s", status, h.stderr.String())
	}
}
