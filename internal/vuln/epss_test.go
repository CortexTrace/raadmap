package vuln

import (
	"net/http"
	"strings"
	"testing"
)

// TestParseLikelihoods reads the fixture table: the comment line, the
// header, good rows and rows that must be skipped.
func TestParseLikelihoods(t *testing.T) {
	wanted := map[string]bool{"CVE-2099-10001": true, "CVE-2099-10003": true, "CVE-2099-10007": true, "CVE-2099-20001": true}
	got, err := parseLikelihoods(strings.NewReader(string(fixture(t, "epss.csv"))), wanted)
	if err != nil {
		t.Fatal(err)
	}
	if got.Rows != 8 || got.Detail != "model_version:v2099.01.01,score_date:2099-01-02T00:00:00+0000" {
		t.Errorf("rows %d, detail %q", got.Rows, got.Detail)
	}
	if len(got.Scores) != 2 || got.Scores["CVE-2099-10001"] != 0.6231 || got.Scores["CVE-2099-20001"] != 0.944 {
		t.Errorf("scores = %v; a score outside 0 to 1, a malformed one and an unwanted one must be skipped", got.Scores)
	}
}

// TestParseLikelihoodsRefusesOtherFiles checks files that are not the
// scores table.
func TestParseLikelihoodsRefusesOtherFiles(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"comment only":  "#model_version:v1\n",
		"header only":   "cve,epss,percentile\n",
		"other columns": "id,score\nCVE-2099-1,0.5\n",
		"html":          "<html><body>Not found</body></html>\n",
		"long line":     "cve,epss,percentile\n" + strings.Repeat("x", maxEPSSLine+10) + "\n",
	}
	for name, text := range cases {
		if _, err := parseLikelihoods(strings.NewReader(text), nil); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	old, err := parseLikelihoods(strings.NewReader("cve,epss,percentile\nCVE-2099-0001,0.5,0.9\n"), map[string]bool{"CVE-2099-0001": true})
	if err != nil || old.Scores["CVE-2099-0001"] != 0.5 || old.Detail != "" {
		t.Errorf("a file with no comment line must still be read: %+v, %v", old, err)
	}
}

// TestScoresFileMustBeCompressed checks that a server sending something
// other than the compressed table fails the update cleanly.
func TestScoresFileMustBeCompressed(t *testing.T) {
	f, _ := fakeFetcher(func(*http.Request) (*http.Response, error) {
		return answer(http.StatusOK, nil, "cve,epss,percentile\n"), nil
	})
	u, err := newUpdater(Options{Dir: t.TempDir(), Products: testProducts()})
	if err != nil {
		t.Fatal(err)
	}
	u.fetch = f
	if _, err := u.fetchLikelihoods(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "gzip") {
		t.Errorf("want an error naming the compression, got %v", err)
	}
}

// TestCatalogueMustHoldEntries checks that an empty or malformed catalogue
// fails the update instead of silently marking nothing.
func TestCatalogueMustHoldEntries(t *testing.T) {
	for name, body := range map[string]string{"empty list": `{"catalogVersion":"1","vulnerabilities":[]}`, "not json": "<html>"} {
		f, _ := fakeFetcher(func(*http.Request) (*http.Response, error) {
			return answer(http.StatusOK, nil, body), nil
		})
		u, err := newUpdater(Options{Dir: t.TempDir(), Products: testProducts()})
		if err != nil {
			t.Fatal(err)
		}
		u.fetch = f
		if _, err := u.fetchExploited(t.Context()); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
