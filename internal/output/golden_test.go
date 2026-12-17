package output

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// update rewrites the golden files from the current output:
//
//	go test ./internal/output -run Golden -update
//
// Read the difference before committing it; docs/OUTPUT.md quotes the example
// files and TestDocumentationQuotesTheExamples fails until it is brought in
// line.
var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// goldenFormats names the file extension of each format's golden file.
var goldenFormats = map[string]string{
	FormatText:      "txt",
	FormatJSONLines: "jsonl",
	FormatXML:       "xml",
	FormatGrep:      "grep",
	FormatHTML:      "html",
}

// goldenReports are the reports rendered to golden files, by file name.
var goldenReports = map[string]func() Report{
	"full":    fullReport,
	"devices": devicesReport,
	"udp":     udpReport,
	"packet":  packetReport,
	"finack":  finAckReport,
}

// goldenPath is where the golden file of a report in a format lives.
func goldenPath(name, format string) string {
	return filepath.Join("testdata", name+"."+goldenFormats[format])
}

// render writes a report in a format and returns the bytes.
func render(t *testing.T, format string, r Report) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteReport(&buf, format, r); err != nil {
		t.Fatalf("WriteReport(%s): %v", format, err)
	}
	return buf.Bytes()
}

func TestGoldenReports(t *testing.T) {
	for name, build := range goldenReports {
		for _, format := range Formats() {
			t.Run(name+"/"+format, func(t *testing.T) {
				got := render(t, format, build())
				path := goldenPath(name, format)
				if *update {
					if err := os.WriteFile(path, got, 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v (run the test with -update to create it)", err)
				}
				if !bytes.Equal(got, want) {
					line, gotLine, wantLine := firstDifference(got, want)
					t.Errorf("%s differs from the golden file at line %d; run with -update and read the difference.\n got %q\nwant %q",
						path, line, excerpt(gotLine, wantLine), excerpt(wantLine, gotLine))
				}
			})
		}
	}
}

// firstDifference returns the number of the first line at which two outputs
// differ, and that line in each.
func firstDifference(got, want []byte) (line int, gotLine, wantLine string) {
	gotLines, wantLines := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	for i := range max(len(gotLines), len(wantLines)) {
		if i >= len(gotLines) {
			return i + 1, "", wantLines[i]
		}
		if i >= len(wantLines) {
			return i + 1, gotLines[i], ""
		}
		if gotLines[i] != wantLines[i] {
			return i + 1, gotLines[i], wantLines[i]
		}
	}
	return 0, "", ""
}

// excerptLength is how much of a differing line a failure shows on each side
// of the first difference; a JSON line can run to thousands of characters.
const excerptLength = 80

// excerpt returns the part of line around the first byte at which it differs
// from other.
func excerpt(line, other string) string {
	at := 0
	for at < len(line) && at < len(other) && line[at] == other[at] {
		at++
	}
	return line[max(at-excerptLength, 0):min(at+excerptLength, len(line))]
}

// TestReportsAreRepeatable guards against output that depends on map order.
func TestReportsAreRepeatable(t *testing.T) {
	for _, format := range Formats() {
		first := render(t, format, fullReport())
		for range 20 {
			if again := render(t, format, fullReport()); !bytes.Equal(first, again) {
				t.Fatalf("%s output changed between two runs of the same report", format)
			}
		}
	}
}
