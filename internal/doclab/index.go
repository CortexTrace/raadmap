package doclab

import (
	"compress/gzip"
	"context"
	"embed"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// This file is the laboratory's vulnerability index: the recorded answers
// of the three public sources and the building of an index from them.

// recorded holds the sources' answers, in the sources' own layouts, for
// invented records: one file of vulnerability records per product
// identifier, the catalogue of vulnerabilities known to be exploited, and
// the likelihood scores.
//
//go:embed testdata/index
var recorded embed.FS

// Where the recorded answers are, inside recorded.
const (
	indexFixture = "testdata/index"
	// recordsFolder holds one file per product identifier, named after it
	// with the colons written as underscores.
	recordsFolder = "nvd"
	catalogueFile = "kev.json"
	scoresFile    = "epss.csv"
)

// noRecords is the vulnerability source's answer for a product it has no
// record of.
const noRecords = `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`

// Built is the moment the laboratory's index is stamped with. It is in the
// year of the invented identifiers, so that no example shows a date that
// could be taken for a real index.
var Built = time.Date(2099, time.January, 2, 12, 0, 0, 0, time.UTC)

// Sources starts a stand-in for the three public sources on this machine
// and returns where it answers. It serves the recorded answers; a product
// with no file has no records. Call the returned function to stop it.
func Sources() (endpoints vuln.Endpoints, stop func()) {
	mux := http.NewServeMux()
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		product := strings.TrimPrefix(r.URL.Query().Get("virtualMatchString"), cpe.Prefix)
		raw, err := recorded.ReadFile(path.Join(indexFixture, recordsFolder, strings.ReplaceAll(product, ":", "_")+".json"))
		if err != nil {
			raw = []byte(noRecords)
		}
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(mustRead(catalogueFile))
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, _ *http.Request) {
		// The real file is compressed, so the stand-in's is too.
		compressed := gzip.NewWriter(w)
		_, _ = compressed.Write(mustRead(scoresFile))
		_ = compressed.Close()
	})
	server := httptest.NewServer(mux)
	return vuln.Endpoints{NVD: server.URL + "/nvd", KEV: server.URL + "/kev", EPSS: server.URL + "/epss"}, server.Close
}

// mustRead returns one recorded answer. The files are compiled in, so a
// missing one is a mistake in this package and not something a caller can
// handle.
func mustRead(name string) []byte {
	raw, err := recorded.ReadFile(path.Join(indexFixture, name))
	if err != nil {
		panic("doclab: " + err.Error())
	}
	return raw
}

// BuildIndex builds the laboratory's index in dir, as "raadmap vuln
// update" builds a real one: for every product of the built-in product
// table, from the three sources. The sources are the stand-in of Sources
// and the index is stamped with Built, so it is the same on every run.
func BuildIndex(ctx context.Context, dir string) error {
	table, err := cpe.Default()
	if err != nil {
		return err
	}
	endpoints, stop := Sources()
	defer stop()
	_, err = vuln.Update(ctx, vuln.Options{
		Dir:       dir,
		Products:  table.ProductIDs(),
		Endpoints: endpoints,
		Now:       func() time.Time { return Built },
	})
	return err
}
