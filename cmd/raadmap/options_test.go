package main

import (
	"bytes"
	"encoding/xml"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/dnsclient/dnstest"
	"github.com/cortextrace/raadmap/internal/output"
)

// This file runs, through the program's own entry point and against this
// machine alone, the options that need no hand-made packet: the choice of
// DNS servers, the adaptive wait, continuing a scan and its refusals,
// adding to results files, the stylesheet, the trace of identification and
// the list of interfaces.

// readScan reads the JSON lines of a scan from a file.
func readScan(t *testing.T, path string) *output.Earlier {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	earlier, err := output.ReadJSONLines(f)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return earlier
}

// onMachineWithDNS runs the command on a machine whose DNS servers are
// asked on the port of a test's own server.
func onMachineWithDNS(server *dnstest.Server, args ...string) result {
	var out, errOut bytes.Buffer
	m := machine{finder: systemFinder, dnsPort: server.Addr().Port()}
	code := runOn(m, args, strings.NewReader(""), &out, &errOut)
	return result{code: code, stdout: out.String(), stderr: errOut.String()}
}

func TestNamesAreResolvedThroughTheServersNamed(t *testing.T) {
	server, err := dnstest.Start(dnstest.Zone{
		Addresses: map[string][]netip.Addr{"scanme.lab.test.": {netip.MustParseAddr("127.0.0.1")}},
		Pointers:  map[string][]string{"1.0.0.127.in-addr.arpa.": {"answered-by-the-lab.test."}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	port := sshServer(t)

	// Forward: a name only the named server knows becomes the target.
	// Reverse: the name the report gives the address is the server's.
	got := onMachineWithDNS(server, "--dns-servers", "127.0.0.1", "-4", "--no-vuln", "--greeting-wait", "500ms", "--probe-timeout", "1s", "-p", port, "scanme.lab.test")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the report", got.stdout, "Scan report for scanme.lab.test (127.0.0.1)", "Reverse names: answered-by-the-lab.test", port+"/tcp")
	asked := strings.Join(server.Asked(), "\n")
	wantAll(t, "the questions the named server was asked", asked, "scanme.lab.test. TypeA", "1.0.0.127.in-addr.arpa. TypePTR")

	// A name the server does not know stops the run, and names the name.
	unknown := onMachineWithDNS(server, "--dns-servers", "127.0.0.1", "-sL", "nowhere.lab.test")
	if unknown.code != exitError || !strings.Contains(unknown.stderr, "nowhere.lab.test") {
		t.Errorf("a name the server does not know: exit %d, %q", unknown.code, unknown.stderr)
	}
	// A server given by name is a mistake in the command line.
	byName := raadmap("", "--dns-servers", "resolver.lab.test", "127.0.0.1")
	if byName.code != exitUsage || !strings.Contains(byName.stderr, "is not an IP address") {
		t.Errorf("a server given by name: exit %d, %q", byName.code, byName.stderr)
	}
}

// TestDNSServersAreAskedOnThePortOfTheDNS runs the command as a person
// does, with no port of a test's choosing: the server listens on port 53 of
// a loopback address. Only a system that lets the tests listen there can
// run it (Linux as root, which is how the suite is run in a container);
// elsewhere it is skipped, and the test above holds everything but the
// number of the port.
func TestDNSServersAreAskedOnThePortOfTheDNS(t *testing.T) {
	server, err := dnstest.StartAt(dnstest.Zone{
		Addresses: map[string][]netip.Addr{"scanme.lab.test.": {netip.MustParseAddr("127.0.0.1")}},
	}, "127.0.0.53:53")
	if err != nil {
		t.Skipf("this machine does not let the tests listen on port 53 of a loopback address (%v)", err)
	}
	t.Cleanup(server.Close)
	got := raadmap("", "--dns-servers", "127.0.0.53", "-4", "-n", "-sL", "scanme.lab.test")
	if got.code != exitOK || !strings.Contains(got.stdout, "scanme.lab.test (127.0.0.1)") {
		t.Fatalf("exit %d: %q %q", got.code, got.stdout, got.stderr)
	}
	if !strings.Contains(strings.Join(server.Asked(), "\n"), "scanme.lab.test. TypeA") {
		t.Errorf("the server on port 53 was asked %v", server.Asked())
	}
}

func TestTheAdaptiveWaitIsShownWithReasonsAndInEveryFormat(t *testing.T) {
	port, closed := sshServer(t), closedPort(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "scan")
	got := scanLoopback("", "--no-vuln", "--initial-rtt-timeout", "400ms", "--min-rtt-timeout", "30ms", "--reason", "-d",
		"-p", port+","+closed, "-oA", base, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the debug messages", got.stderr, "waited for at most 400ms", "waited for at most 30ms", "a port is now waited for 30ms")
	// The line is long enough to wrap; it is read with its wrapping undone.
	wantAll(t, "the readable report", strings.Join(strings.Fields(got.stdout), " "), "Answer wait: 30 ms for a shortened try (smoothed round trip ",
		"A TCP try is shortened unless it is a port's last or part of a retry sample")
	host := readScan(t, base+".jsonl").Hosts[0]
	if host.Wait == nil || host.Wait.TimeoutMS != 30 || host.Wait.Samples != 2 {
		t.Errorf("the host line's answer wait: %+v", host.Wait)
	}
	wantAll(t, "the XML document", readFile(t, base+".xml"), `to="30000"`, `<raad:answer_wait smoothed_ms=`, `timeout_ms="30" samples="2"`)

	// A least wait at the ceiling fixes the wait, and nothing says it adapts.
	plain := scanLoopback("", "--no-vuln", "--timeout", "1s", "--min-rtt-timeout", "1s", "--reason", "-d", "-p", port+","+closed,
		"-oJ", filepath.Join(dir, "plain.jsonl"), "127.0.0.1")
	if strings.Contains(plain.stdout+plain.stderr, "Answer wait") || strings.Contains(plain.stderr, "waited for at most") {
		t.Errorf("a scan with a fixed wait speaks of an adaptive one:\n%s\n%s", plain.stdout, plain.stderr)
	}
	if h := readScan(t, filepath.Join(dir, "plain.jsonl")).Hosts[0]; h.Wait != nil {
		t.Errorf("a scan with a fixed wait reports %+v", h.Wait)
	}
	bounds := raadmap("", "--initial-rtt-timeout", "100ms", "--min-rtt-timeout", "200ms", "127.0.0.1")
	if bounds.code != exitUsage || !strings.Contains(bounds.stderr, "--min-rtt-timeout 200ms is above --initial-rtt-timeout 100ms") {
		t.Errorf("a least wait above the first: exit %d, %q", bounds.code, bounds.stderr)
	}
}

func TestVersionTraceShowsEachRequestAndAnswer(t *testing.T) {
	port := greeter(t, "220 lab \x1b[31mready\r\n")
	traced := scanLoopback("", "--no-vuln", "--version-trace", "-p", port, "127.0.0.1")
	if traced.code != exitOK {
		t.Fatalf("exit %d: %s", traced.code, traced.stderr)
	}
	wantAll(t, "the trace", traced.stderr,
		"Probe greeting from 127.0.0.1:"+port+": read 20 byte(s): \"220 lab \\x1b[31mready\\r\\n\"",
		"Probe http-get to 127.0.0.1:"+port+": sent ", "\"GET / HTTP/1.1\\r\\n")
	if strings.ContainsRune(traced.stderr, '\x1b') {
		t.Error("an escape character a service sent reached the screen through the trace")
	}
	// Without the option a scan shows none of it, however much it says.
	plain := scanLoopback("", "--no-vuln", "-d", "-p", port, "127.0.0.1")
	if strings.Contains(plain.stderr, "Probe greeting") {
		t.Errorf("a scan without --version-trace traces identification:\n%s", plain.stderr)
	}
}

func TestIflistPrintsInterfacesAndRoutesAndSendsNothing(t *testing.T) {
	got := raadmap("", "--iflist")
	if got.code != exitOK || got.stderr != "" {
		t.Fatalf("exit %d, standard error %q", got.code, got.stderr)
	}
	wantAll(t, "the list", got.stdout, "Interfaces of this machine (", "NAME", "HARDWARE ADDRESS", "ADDRESSES", "loopback", "127.0.0.1/8", "Routes")
	if strings.Contains(got.stdout, "scan report") {
		t.Error("--iflist ran a scan")
	}
}

func TestNoninteractiveIsAcceptedAndChangesNothing(t *testing.T) {
	port := sshServer(t)
	with := scanToJSON("--no-vuln", "--noninteractive", "-p", port, "127.0.0.1")
	without := scanToJSON("--no-vuln", "-p", port, "127.0.0.1")
	if with.code != exitOK || len(portRecords(t, with.stdout)) != 1 || len(portRecords(t, without.stdout)) != 1 {
		t.Fatalf("exit %d: %s", with.code, with.stderr)
	}
	off := raadmap("", "--noninteractive=false", "127.0.0.1")
	if off.code != exitUsage || !strings.Contains(off.stderr, "cannot be switched off") {
		t.Errorf("--noninteractive=false: exit %d, %q", off.code, off.stderr)
	}
}

func TestAppendOutputAddsToEachFileAndKeepsItValid(t *testing.T) {
	port := sshServer(t)
	dir := t.TempDir()
	text, grep, lines, document := filepath.Join(dir, "a.txt"), filepath.Join(dir, "a.grep"), filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.xml")
	scan := func(extra ...string) result {
		return scanLoopback("", append([]string{"-q", "--no-vuln", "-p", port, "-oN", text, "-oG", grep, "-oJ", lines, "127.0.0.1"}, extra...)...)
	}
	// Without the option a second run replaces what the first wrote.
	for range 2 {
		if got := scan(); got.code != exitOK {
			t.Fatalf("exit %d: %s", got.code, got.stderr)
		}
	}
	once := map[string]string{text: readFile(t, text), grep: readFile(t, grep), lines: readFile(t, lines)}
	if n := strings.Count(once[text], "scan report\n"); n != 1 {
		t.Fatalf("two runs without --append-output left %d reports in the file", n)
	}
	// With it, each run is added after what the file holds.
	for range 2 {
		if got := scan("--append-output"); got.code != exitOK {
			t.Fatalf("exit %d: %s", got.code, got.stderr)
		}
	}
	appended := readFile(t, text)
	if n := strings.Count(appended, "scan report\n"); n != 3 {
		t.Errorf("the readable report file holds %d reports, want the first and two added", n)
	}
	if !strings.Contains(appended, "\n\nRaadMap ") {
		t.Error("a report added to the file is not kept apart from the one before it by a blank line")
	}
	if n := strings.Count(readFile(t, grep), "Host: 127.0.0.1"); n != 3*strings.Count(once[grep], "Host: 127.0.0.1") {
		t.Errorf("the line form holds %d host lines after three runs", n)
	}
	all := readFile(t, lines)
	if n := strings.Count(all, `"record":"run"`); n != 3 {
		t.Errorf("the JSON lines hold %d runs, want 3", n)
	}
	for i, line := range strings.Split(strings.TrimSuffix(all, "\n"), "\n") {
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			t.Errorf("line %d of the JSON lines is not one object: %q", i+1, line)
		}
	}
	// A reader takes the last run of such a file, whole.
	last := readScan(t, lines)
	if len(last.Records) != 1 || len(last.Hosts) != 1 {
		t.Errorf("the last run read back holds %d port(s) and %d host(s), want one of each", len(last.Records), len(last.Hosts))
	}

	// XML: a new file is written as usual; a file that holds a document
	// is refused before anything is scanned, and is left as it was.
	first := scanLoopback("", "-q", "--no-vuln", "--append-output", "-p", port, "-oX", document, "127.0.0.1")
	if first.code != exitOK {
		t.Fatalf("--append-output into a new XML file: exit %d: %s", first.code, first.stderr)
	}
	held := readFile(t, document)
	if err := xml.Unmarshal([]byte(held), new(struct{})); err != nil {
		t.Fatalf("the XML document does not parse: %v", err)
	}
	textBefore := readFile(t, text)
	second := scanLoopback("", "-q", "--no-vuln", "--append-output", "-p", port, "-oN", text, "-oX", document, "127.0.0.1")
	if second.code != exitError || !strings.Contains(second.stderr, "already holds an XML document") || !strings.Contains(second.stderr, "--append-output") {
		t.Errorf("--append-output into an XML file that holds a document: exit %d, %q", second.code, second.stderr)
	}
	if readFile(t, document) != held || readFile(t, text) != textBefore {
		t.Error("the refused run changed a file")
	}
	if n := strings.Count(readFile(t, document), "<nmaprun "); n != 1 {
		t.Errorf("the XML file holds %d documents", n)
	}
}

func TestResumeRefusesWhatItCannotContinue(t *testing.T) {
	port, closed := sshServer(t), closedPort(t)
	dir := t.TempDir()
	t.Chdir(dir)
	if got := scanLoopback("", "-q", "--no-vuln", "-p", port, "-oJ", "done.jsonl", "-oN", "done.txt", "127.0.0.1"); got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	before := readFile(t, "done.jsonl")
	if err := os.WriteFile("old.jsonl", []byte(`{"host":"127.0.0.1","ip":"127.0.0.1","port":22,"protocol":"tcp","state":"open","service":"ssh"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"a scan that ran to its end", []string{"--resume", "done.jsonl"}, []string{"there is nothing to continue", "done.jsonl"}},
		{"other ports", []string{"--resume", "done.jsonl", "-n", "--no-vuln", "-p", closed, "127.0.0.1"},
			[]string{"other targets or ports", "Its command line was: raadmap ", "--resume done.jsonl without targets"}},
		{"other targets", []string{"--resume", "done.jsonl", "-n", "--no-vuln", "-p", port, "localhost"}, []string{"other targets or ports"}},
		{"another option that shapes a result", []string{"--resume", "done.jsonl", "--show-closed"}, []string{"other options that shape a result"}},
		{"a readable report", []string{"--resume", "done.txt"}, []string{"not the JSON lines of a RaadMap scan", "-oJ"}},
		{"a file of an earlier layout", []string{"--resume", "old.jsonl"}, []string{"not the JSON lines of a RaadMap scan", "does not open a run"}},
		{"a file that is not there", []string{"--resume", "missing.jsonl"}, []string{"cannot continue the scan", "missing.jsonl"}},
	}
	for _, c := range cases {
		got := raadmap("", c.args...)
		if got.code != exitError {
			t.Errorf("%s: exit %d, want %d: %s", c.name, got.code, exitError, got.stderr)
		}
		wantAll(t, c.name, got.stderr, c.want...)
		if got.stdout != "" {
			t.Errorf("%s: a refused run printed %q", c.name, got.stdout)
		}
	}
	if readFile(t, "done.jsonl") != before {
		t.Error("a refused run changed the file it was asked to continue")
	}
	twice := raadmap("", "--resume", "done.jsonl", "--resume", "done.jsonl")
	if twice.code != exitUsage {
		t.Errorf("--resume given twice: exit %d", twice.code)
	}
}

func TestTheXMLReportNamesTheStylesheetAsked(t *testing.T) {
	port := sshServer(t)
	dir := t.TempDir()
	document := filepath.Join(dir, "scan.xml")
	second := func(args ...string) string {
		t.Helper()
		got := scanLoopback("", append([]string{"-q", "--no-vuln", "-p", port, "-oX", document, "127.0.0.1"}, args...)...)
		if got.code != exitOK {
			t.Fatalf("%q: exit %d: %s", args, got.code, got.stderr)
		}
		return strings.Split(readFile(t, document), "\n")[1]
	}
	if line := second(); strings.Contains(line, "stylesheet") {
		t.Errorf("a plain run names a stylesheet: %q", line)
	}
	if line := second("--no-stylesheet"); strings.Contains(line, "stylesheet") {
		t.Errorf("--no-stylesheet names a stylesheet: %q", line)
	}
	if line, want := second("--stylesheet", "raadmap.xsl"), `<?xml-stylesheet href="raadmap.xsl" type="text/xsl"?>`; line != want {
		t.Errorf("--stylesheet raadmap.xsl: %q, want %q", line, want)
	}
	if line, want := second("--webxml"), `<?xml-stylesheet href="`+cli.WebStylesheet+`" type="text/xsl"?>`; line != want {
		t.Errorf("--webxml: %q, want %q", line, want)
	}
	if !strings.HasSuffix(cli.WebStylesheet, "/docs/raadmap.xsl") {
		t.Errorf("--webxml names %s, which is not the stylesheet of the repository", cli.WebStylesheet)
	}
}

// stylesheetPath is RaadMap's own stylesheet, from this package's folder.
const stylesheetPath = "docs/raadmap.xsl"

// TestTheStylesheetTurnsAReportIntoAPage transforms a real XML report with
// RaadMap's own stylesheet and checks that the page shows what the report
// holds. The transformation is done by xsltproc, a program many systems
// carry; where it is missing the test is skipped, and the stylesheet is
// still held to being well-formed by the test below.
func TestTheStylesheetTurnsAReportIntoAPage(t *testing.T) {
	processor, err := exec.LookPath("xsltproc")
	if err != nil {
		t.Skip("xsltproc is not installed on this machine")
	}
	port, closed := sshServer(t), closedPort(t)
	dir := t.TempDir()
	document := filepath.Join(dir, "scan.xml")
	got := scanLoopback("", "-q", "--no-vuln", "--show-closed", "--initial-rtt-timeout", "500ms", "-p", port+","+closed, "-oX", document, "--stylesheet", "raadmap.xsl", "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	page, err := exec.Command(processor, "--nonet", filepath.Join(repositoryRoot, filepath.FromSlash(stylesheetPath)), document).CombinedOutput()
	if err != nil {
		t.Fatalf("the stylesheet could not be applied: %v\n%s", err, page)
	}
	wantAll(t, "the page", string(page),
		"<html", "RaadMap scan report", "127.0.0.1", port, closed, ">open<", ">closed<", "ssh", "OpenSSH", "9.9", "1 address", "Answer wait",
		"ms for a shortened try (smoothed round trip", "A TCP try is shortened unless it is a port's last or part of a retry sample",
		"No port is taken to give no answer before one of its tries waited the whole timeout.")
	if strings.Contains(string(page), "A UDP try") {
		t.Error("the page of a TCP scan states the rule of the wait for UDP ports")
	}
	if strings.Contains(string(page), "<nmaprun") || strings.Contains(string(page), "raad:") {
		t.Error("the page still holds elements of the XML report")
	}

	// A run of both transports names each way its ports were scanned.
	both := filepath.Join(dir, "both.xml")
	udpPort := udpStandIn(t, "lab")
	got = scanLoopback("", "-q", "--no-vuln", "-sT", "-sU", "-p", "T:"+port+",U:"+udpPort, "-oX", both, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	page, err = exec.Command(processor, "--nonet", filepath.Join(repositoryRoot, filepath.FromSlash(stylesheetPath)), both).CombinedOutput()
	if err != nil {
		t.Fatalf("the stylesheet could not be applied: %v\n%s", err, page)
	}
	wantAll(t, "the page of a TCP and UDP scan", string(page), "tcp connect", "udp<span", udpPort, "UDP ports: </span>1 open, 0 closed, 0 filtered, 0 open|filtered", "UDP ports: 1 open",
		"A TCP try is shortened unless", "A UDP try waits the whole timeout unless --initial-rtt-timeout or --min-rtt-timeout was given")
}

func TestTheStylesheetIsWellFormedAndOurs(t *testing.T) {
	raw := readFile(t, filepath.Join(repositoryRoot, filepath.FromSlash(stylesheetPath)))
	var sheet struct {
		XMLName   xml.Name
		Version   string `xml:"version,attr"`
		Templates []struct {
			Match string `xml:"match,attr"`
		} `xml:"template"`
	}
	if err := xml.Unmarshal([]byte(raw), &sheet); err != nil {
		t.Fatalf("the stylesheet is not well-formed XML: %v", err)
	}
	if sheet.XMLName.Space != "http://www.w3.org/1999/XSL/Transform" || sheet.XMLName.Local != "stylesheet" || sheet.Version != "1.0" {
		t.Errorf("the stylesheet's root is %+v version %q, want an XSLT 1.0 stylesheet", sheet.XMLName, sheet.Version)
	}
	if len(sheet.Templates) == 0 || sheet.Templates[0].Match != "/" {
		t.Errorf("the stylesheet has no template for the document: %+v", sheet.Templates)
	}
	wantAll(t, "the stylesheet", raw, "Apache License, Version 2.0", output.XMLNamespace)
}
