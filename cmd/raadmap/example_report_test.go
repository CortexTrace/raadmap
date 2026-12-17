package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cortextrace/raadmap/internal/doclab"
)

// The HTML report the documentation links to is a run, like every example
// of program output on its pages: the file the documented scan of the
// laboratory wrote (see docs_test.go). The test below makes that scan and
// fails when the file in the repository is anything else, the times a run
// measures apart. To write it afresh after a change to the report:
//
//	go test ./cmd/raadmap -run ExampleHTMLReport -update
//
// The picture beside it is a screenshot of that file in a browser; take it
// again when the look of the report changes.

// Where the example report is, inside the repository, and the name of the
// file the documented scan writes it to.
const (
	exampleReportPath = "docs/examples/scan.html"
	exampleReportFile = "scan.html"
)

func TestTheExampleHTMLReportIsARun(t *testing.T) {
	lab := openLaboratory(t)
	fresh, err := lab.produce(doclab.Example{Command: exampleScan, File: exampleReportFile})
	if err != nil {
		t.Fatal(err)
	}
	path := pagePath(repositoryRoot, exampleReportPath)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(fresh), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	shown, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to write it)", err)
	}
	if !sameRun(string(shown), fresh) {
		t.Errorf("%s is not what %q writes today; run the test with -update and read the difference", exampleReportPath, exampleScan)
	}
}
