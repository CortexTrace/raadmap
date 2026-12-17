package main

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// nvdFixture is the hand-written page of made-up OpenSSH records the
// vulnerability package tests with.
const nvdFixture = "../../internal/vuln/testdata/nvd/a_openbsd_openssh.json"

// emptyPage is what the stand-in answers for a product it holds nothing for.
const emptyPage = `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"format":"NVD_CVE","version":"2.0","timestamp":"2099-01-02T03:04:05.678","vulnerabilities":[]}`

// localIndex builds a small real index from the fixture, with a stand-in for
// the public source on this machine, and makes it the index scans in this
// test read.
func localIndex(t *testing.T) {
	t.Helper()
	page, err := os.ReadFile(nvdFixture)
	if err != nil {
		t.Fatal(err)
	}
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Query().Get("virtualMatchString"), "openbsd:openssh") {
			w.Write(page)
			return
		}
		w.Write([]byte(emptyPage))
	}))
	t.Cleanup(source.Close)
	dir := t.TempDir()
	_, err = vuln.Update(t.Context(), vuln.Options{
		Dir:         dir,
		Products:    []cpe.ID{{Part: cpe.PartApplication, Vendor: "openbsd", Product: "openssh"}},
		Endpoints:   vuln.Endpoints{NVD: source.URL, KEV: source.URL, EPSS: source.URL},
		WithoutKEV:  true,
		WithoutEPSS: true,
	})
	if err != nil {
		t.Fatalf("building the test index: %v", err)
	}
	t.Setenv(vuln.DirEnv, dir)
}

func TestVulnCommandIsHandedToItsOwnPackage(t *testing.T) {
	help := raadmap("", "vuln", "help")
	if help.code != exitOK || !strings.Contains(help.stdout, "Usage: raadmap vuln <command>") {
		t.Errorf("vuln help: code %d, stdout %q", help.code, help.stdout)
	}
	status := raadmap("", "vuln", "status")
	if status.code != exitError || !strings.Contains(status.stdout+status.stderr, "raadmap vuln update") {
		t.Errorf("vuln status with no index: code %d, stdout %q, stderr %q; want it to say how to build one", status.code, status.stdout, status.stderr)
	}
	if unknown := raadmap("", "vuln", "no-such-command"); unknown.code != exitUsage {
		t.Errorf("an unknown vuln command gave code %d", unknown.code)
	}
}

func TestScanMatchesVulnerabilitiesFromTheLocalIndex(t *testing.T) {
	localIndex(t)
	port := greeter(t, "SSH-2.0-OpenSSH_9.6p1\r\n")
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	got := scanLoopback("", "-p", port, "-oJ", path, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the report of a scan with an index", flat(got.stdout),
		"OpenSSH 9.6p1",
		"Vulnerabilities (4 may apply)",
		"CVE-2099-10001", "version match, not confirmed",
		"Vulnerabilities: 4 may apply",
		"Note: "+vuln.NVDNotice,
	)
	for _, absent := range []string{"Vulnerabilities were not matched", "Known-exploited status comes from", "EPSS"} {
		if strings.Contains(got.stdout, absent) {
			t.Errorf("the report says %q, which is not true of this index:\n%s", absent, got.stdout)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recs := portRecords(t, string(data))
	if len(recs) != 1 {
		t.Fatalf("file holds %d port record(s), want 1", len(recs))
	}
	if list, _ := recs[0]["vulnerabilities"].([]any); len(list) != 4 {
		t.Errorf("the JSON line carries %d vulnerabilities, want the 4 matched: %v", len(list), recs[0]["vulnerabilities"])
	}
	if ids, _ := recs[0]["cpe"].([]any); len(ids) != 1 || ids[0] != "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*" {
		t.Errorf("the JSON line carries the identifiers %v", recs[0]["cpe"])
	}
}

func TestNoVulnLeavesIdentifiersAndVulnerabilitiesOut(t *testing.T) {
	localIndex(t)
	port := greeter(t, "SSH-2.0-OpenSSH_9.6p1\r\n")
	got := scanToJSON("--no-vuln", "-p", port, "127.0.0.1")
	recs := portRecords(t, got.stdout)
	if got.code != exitOK || len(recs) != 1 {
		t.Fatalf("exit %d, %d record(s), stderr %q", got.code, len(recs), got.stderr)
	}
	if recs[0]["cpe"] != nil || recs[0]["vulnerabilities"] != nil {
		t.Errorf("--no-vuln still added %v and %v", recs[0]["cpe"], recs[0]["vulnerabilities"])
	}
	if strings.Contains(got.stderr, "vulnerabilities") {
		t.Errorf("--no-vuln still talks about matching: %q", got.stderr)
	}
	report := scanLoopback("", "--no-vuln", "-p", port, "127.0.0.1").stdout
	if strings.Contains(report, "CVE-") || strings.Contains(report, "raadmap vuln update") {
		t.Errorf("the report of a --no-vuln scan mentions vulnerabilities:\n%s", report)
	}
}

func TestJSONLinesStreamOnlyWhenNothingIsAddedAfterTheScan(t *testing.T) {
	matching := plan(t, "-p", "22", "127.0.0.1")
	if !matching.MatchVulnerabilities || streamWhileScanning(matching) {
		t.Errorf("a scan that matches must write its JSON lines at the end: matching %v, streaming %v",
			matching.MatchVulnerabilities, streamWhileScanning(matching))
	}
	for _, args := range [][]string{{"--no-vuln"}, {"--identify=false"}} {
		p := plan(t, append(args, "-p", "22", "127.0.0.1")...)
		if p.MatchVulnerabilities || !streamWhileScanning(p) {
			t.Errorf("%v: matching %v, streaming %v; want the lines streamed", args, p.MatchVulnerabilities, streamWhileScanning(p))
		}
	}
}

func TestMatcherNotes(t *testing.T) {
	built := time.Date(2026, time.December, 1, 8, 0, 0, 0, time.UTC)
	index := &vuln.Index{Manifest: vuln.Manifest{Built: built, Sources: []vuln.SourceInfo{{Name: vuln.SourceNVD}, {Name: vuln.SourceEPSS}}}}
	m := &matcher{index: index, now: func() time.Time { return built.Add(8 * hoursPerDay * time.Hour) }}
	notes := strings.Join(notesOf(m, vuln.Summary{
		Vulnerabilities: 3, Conditioned: 1, Conditional: 2, RuledOut: 4, RuledOutKnownExploited: 1,
		Truncated: 1, Omitted: 59, OmittedScoped: 58,
		Uncovered: []string{"a:x:one", "a:x:two", "a:x:three", "a:x:four", "a:x:five", "a:x:six"},
	}), "\n")
	wantAll(t, "the notes of a scan matched against an old, partial index", notes,
		"built on 2026-12-01, more than 7 days ago",
		"not built for 6 product(s) found here (a:x:one, a:x:two, a:x:three, a:x:four, a:x:five and 1 more)",
		"listed all the same: 1 match(es) known to be exploited, each published under a condition the scan did not establish",
		"the report leaves out 2 record(s): each is published for one edition or build of a product",
		"None of them is known to be exploited: one that is would be listed with its condition.",
		"the scan ruled out 4 record(s): each is published only for an operating system of another family than the address's own services state; "+
			`1 of them known to be exploited, each listed under its port after "Ruled out:" with the condition and what ruled it out, `+
			"and counted with no match.",
		"more than 50 vulnerabilities matched on 1 port(s), so 59 match(es) are not listed in the readable report, the JSON lines, the XML or the HTML report, "+
			"58 of them client-side or needing a module.",
		"Every match known to be exploited is listed, then the highest scores.",
		"Scan with --vuln-limit N for a longer list, or --vuln-limit 0 for every match.",
		vuln.NVDNotice, vuln.EPSSNotice,
	)
	if clean := strings.Join(notesOf(m, vuln.Summary{Vulnerabilities: 1, RuledOut: 2}), "\n"); !strings.Contains(clean,
		"the scan ruled out 2 record(s)") || !strings.Contains(clean, "; none of them is known to be exploited.") {
		t.Errorf("the note about records ruled out must say that none is known to be exploited:\n%s", clean)
	}
	if strings.Contains(notes, vuln.KEVNotice) {
		t.Errorf("the notice of a source the index was not built from is shown:\n%s", notes)
	}
	if onlyRuledOut := strings.Join(notesOf(m, vuln.Summary{RuledOut: 1, RuledOutKnownExploited: 1}), "\n"); !strings.Contains(onlyRuledOut, vuln.NVDNotice) {
		t.Errorf("a report whose only entry is a record ruled out shows the source's data, so it must carry the source's notice:\n%s", onlyRuledOut)
	}
	m.now = func() time.Time { return built.Add(time.Hour) }
	if fresh := notesOf(m, vuln.Summary{}); len(fresh) != 0 {
		t.Errorf("a fresh index with nothing matched needs no note, got %q", fresh)
	}
	none := &matcher{}
	if got := notesOf(none, vuln.Summary{}); len(got) != 1 || got[0] != noIndexNote {
		t.Errorf("with no index the one note says how to build one, got %q", got)
	}
	unusable := &matcher{indexFault: "the index is of a later layout"}
	if got := notesOf(unusable, vuln.Summary{}); len(got) != 1 || got[0] != "vulnerabilities were not matched: the index is of a later layout" {
		t.Errorf("with an index that cannot be used the one note says why, got %q", got)
	}
	if len("Note: "+noIndexNote) > 100 {
		t.Errorf("the note about a missing index must fit one line of the report, it is %d characters", len("Note: "+noIndexNote))
	}
}

func TestDatabaseDirectoryWithoutATableUsesTheBuiltInOne(t *testing.T) {
	table, err := identifierTable(t.TempDir())
	if err != nil || len(table.Names("OpenSSH", "9.6p1")) == 0 {
		t.Errorf("table = %v, err = %v; want the built-in table", table, err)
	}
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, cpe.FileName), []byte("{{{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := identifierTable(broken); err == nil {
		t.Error("a table that cannot be read must stop the run, not be skipped")
	}
}

// conversationWait bounds how long the mail stand-in may take to notice that
// the scanner has closed its connections.
const conversationWait = 5 * time.Second

// mailServer starts a loopback listener that greets like an SMTP server and
// answers EHLO, and returns its port and the lines clients have sent it.
//
// The scanner may close a connection straight after its last line, before
// the server has read it, so received waits until every connection the
// server accepted has ended. A connection the scanner read the greeting on
// was accepted before the scan could finish, so none is missed.
func mailServer(t *testing.T) (port string, received func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var lines []string
	var accepted, ended int
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted++
			mu.Unlock()
			go func() {
				defer func() {
					c.Close()
					mu.Lock()
					ended++
					mu.Unlock()
				}()
				c.Write([]byte("220 mail.raadmap.test ESMTP Postfix\r\n"))
				scanner := bufio.NewScanner(c)
				for scanner.Scan() {
					mu.Lock()
					lines = append(lines, scanner.Text())
					mu.Unlock()
					if strings.HasPrefix(scanner.Text(), "EHLO ") {
						c.Write([]byte("250-mail.raadmap.test\r\n250 STARTTLS\r\n"))
					}
				}
			}()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), func() []string {
		t.Helper()
		deadline := time.Now().Add(conversationWait)
		for {
			mu.Lock()
			settled := accepted > 0 && accepted == ended
			if settled || time.Now().After(deadline) {
				defer mu.Unlock()
				if !settled {
					t.Fatalf("the mail stand-in still had %d of %d connections open", accepted-ended, accepted)
				}
				return append([]string(nil), lines...)
			}
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestCapabilityQuestionsAreAskedUnlessSwitchedOff(t *testing.T) {
	port, received := mailServer(t)
	asked := scanLoopback("", "-p", port, "127.0.0.1")
	wantAll(t, "the report of a mail server that was asked what it supports", flat(asked.stdout), "Postfix", "STARTTLS offered")
	if lines := received(); len(lines) != 2 || !strings.HasPrefix(lines[0], "EHLO ") || lines[1] != "QUIT" {
		t.Errorf("the server received %q, want EHLO then QUIT", lines)
	}

	port, received = mailServer(t)
	silent := scanLoopback("", "--no-capability-questions", "-p", port, "127.0.0.1")
	wantAll(t, "the report of a mail server that was only listened to", silent.stdout, "Postfix")
	if strings.Contains(silent.stdout, "STARTTLS") {
		t.Errorf("the report states an extension the server was never asked about:\n%s", silent.stdout)
	}
	for _, line := range received() {
		if strings.HasPrefix(line, "EHLO") || line == "QUIT" {
			t.Errorf("with --no-capability-questions the server still received %q", line)
		}
	}
}

// notesOf returns the closing notes a matcher adds to a report for a
// summary of what was matched.
func notesOf(m *matcher, summary vuln.Summary) []string {
	var report output.Report
	m.addNotes(&report, summary)
	return report.Notes
}
