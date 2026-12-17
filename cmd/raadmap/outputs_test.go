package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// formatWritten reports whether this build writes the format.
func formatWritten(format string) bool {
	return output.WriteReport(io.Discard, format, output.Report{}) == nil
}

func TestEveryFormatIsWrittenOrRefusedBeforeTheScan(t *testing.T) {
	flags := map[string]string{output.FormatText: "-oN", output.FormatXML: "-oX", output.FormatGrep: "-oG", output.FormatHTML: "-oH"}
	for format, flag := range flags {
		path := filepath.Join(t.TempDir(), "scan.out")
		got := scanLoopback("", "-p", sshServer(t), flag, path, "127.0.0.1")
		if !formatWritten(format) {
			if got.code != exitError || !strings.Contains(got.stderr, "cannot be written by this build") {
				t.Errorf("%s: code %d, stderr %q; a format this build lacks must be refused", flag, got.code, got.stderr)
			}
			if _, err := os.Stat(path); err == nil {
				t.Errorf("%s: a file was created for a format that cannot be written", flag)
			}
			continue
		}
		data, err := os.ReadFile(path)
		if got.code != exitOK || err != nil || len(data) == 0 {
			t.Errorf("%s: code %d, file error %v, %d bytes, stderr %q", flag, got.code, err, len(data), got.stderr)
		}
	}
}

func TestOutputAllWritesOneFilePerFormat(t *testing.T) {
	for _, format := range []string{output.FormatText, output.FormatXML, output.FormatGrep} {
		if !formatWritten(format) {
			t.Skipf("this build does not write the %s format yet", format)
		}
	}
	base := filepath.Join(t.TempDir(), "scan")
	port := sshServer(t)
	got := scanLoopback("", "-p", port, "-oA", base, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	for _, ext := range []string{".txt", ".xml", ".grep", ".jsonl", ".html"} {
		if data, err := os.ReadFile(base + ext); err != nil || len(data) == 0 {
			t.Errorf("%s: %v, %d bytes", base+ext, err, len(data))
		}
	}
	xml, _ := os.ReadFile(base + ".xml")
	wantAll(t, "the XML, which names the ports scanned from the plan's list", string(xml), `services="`+port+`"`)
	text, _ := os.ReadFile(base + ".txt")
	if string(text) != got.stdout {
		t.Errorf("the text file and the report on screen differ:\n%s\n---\n%s", text, got.stdout)
	}
}

func TestUnwritableOutputStopsBeforeTheScan(t *testing.T) {
	got := scanLoopback("", "-p", sshServer(t), "-oJ", filepath.Join(t.TempDir(), "no", "such", "dir", "scan.jsonl"), "127.0.0.1")
	if got.code != exitError || !strings.Contains(got.stderr, "cannot write") || strings.Contains(got.stderr, "open,") {
		t.Errorf("code %d, stderr %q", got.code, got.stderr)
	}
}

func TestResultsFileKeepsTheReportOnScreenUnlessQuiet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	got := scanLoopback("", "-p", sshServer(t), "-oJ", path, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	wantAll(t, "standard output, which still shows the report", got.stdout, "Scan report for 127.0.0.1", "OpenSSH 9.9")
	if strings.Contains(got.stdout, `{"host"`) {
		t.Errorf("JSON lines sent to a file also reached standard output:\n%s", got.stdout)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if recs := portRecords(t, string(data)); len(recs) != 1 || recs[0]["product"] != "OpenSSH" {
		t.Errorf("file holds %v", recs)
	}
	quiet := scanLoopback("", "-q", "-p", sshServer(t), "-oJ", path, "127.0.0.1")
	if quiet.code != exitOK || quiet.stdout != "" || quiet.stderr != "" {
		t.Errorf("-q with a results file: exit %d, stdout %q, stderr %q; want silence", quiet.code, quiet.stdout, quiet.stderr)
	}
}

func TestJSONLinesGoToStandardOutputOnlyWhenAsked(t *testing.T) {
	got := scanToJSON("-p", sshServer(t), "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	recs := portRecords(t, got.stdout)
	if len(recs) != 1 {
		t.Fatalf("stdout holds %d port record(s), want 1:\n%s", len(recs), got.stdout)
	}
	rec := recs[0]
	if rec["product"] != "OpenSSH" || rec["version"] != "9.9" || rec["state"] != output.StateOpen || rec["reason"] != output.ReasonConnected {
		t.Errorf("record = %v", rec)
	}
	if strings.Contains(got.stdout, "Scan report for") {
		t.Errorf("the readable report shares standard output with the JSON lines:\n%s", got.stdout)
	}
	wantAll(t, "standard error, which carries the notes when the report is not shown", got.stderr, "Note: Vulnerabilities were not matched")
}
