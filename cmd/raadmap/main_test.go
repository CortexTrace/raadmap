package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// result is what one run of the command produced.
type result struct {
	code   int
	stdout string
	stderr string
}

// raadmap runs the command with the given arguments and standard input.
func raadmap(stdin string, args ...string) result {
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errOut)
	return result{code: code, stdout: out.String(), stderr: errOut.String()}
}

// portRecords decodes the JSON lines that describe ports. A line that
// describes a host carries a "record" key and is left out.
func portRecords(t *testing.T, lines string) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("not a JSON line: %v\n%s", err, line)
		}
		if _, isHost := rec["record"]; !isHost {
			records = append(records, rec)
		}
	}
	return records
}

// noNames is the lookup of names every test starts with: none. The lookup
// of a real run sends datagrams to the device it is asked about, and most
// tests here run on a scripted machine whose addresses are not this
// machine's: asked for real, they would be looked for on whatever network
// the tests happen to run on. A test that wants names sets namesFor itself,
// to a scripted lookup, or to systemNames for a run kept to the loopback
// addresses.
func noNames(*cli.Plan) discover.NameLookup { return nil }

// asProgramEnv is set in the environment of a copy of the tests that is
// started to run as the program, for a test that must signal a process of
// its own (see startProgram).
const asProgramEnv = "RAADMAP_TEST_RUNS_AS_PROGRAM"

// TestMain points the vulnerability index and the registry of hardware
// address blocks at empty folders, so no test reads an index or a registry
// the person running the tests happens to have downloaded, and switches the
// lookup of names off (see noNames).
func TestMain(m *testing.M) {
	if os.Getenv(asProgramEnv) != "" {
		// This copy of the tests was started to be the program itself
		// (see startProgram): it runs the command line it was given and
		// nothing else, in the folders its parent set.
		namesFor = noNames
		os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	namesFor = noNames
	dir, err := os.MkdirTemp("", "raadmap-no-index-")
	if err != nil {
		panic(err)
	}
	registry, err := os.MkdirTemp("", "raadmap-no-registry-")
	if err != nil {
		panic(err)
	}
	os.Setenv(vuln.DirEnv, dir)
	os.Setenv(maker.DirEnv, registry)
	code := m.Run()
	os.RemoveAll(dir)
	os.RemoveAll(registry)
	os.Exit(code)
}

// greeter starts a loopback listener that sends greeting to every client
// and closes, and returns its port.
func greeter(t *testing.T, greeting string) string {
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
			c.Write([]byte(greeting))
			c.Close()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// sshServer starts a loopback listener that greets like an SSH server and
// returns its port.
func sshServer(t *testing.T) string {
	t.Helper()
	return greeter(t, "SSH-2.0-OpenSSH_9.9\r\n")
}

// closedPort returns a loopback port with nothing listening on it.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return strconv.Itoa(port)
}

// quick are options that keep a loopback scan short.
var quick = []string{"--greeting-wait", "500ms", "--probe-timeout", "1s", "-n"}

// scanLoopback runs a quick scan of 127.0.0.1 with extra arguments.
func scanLoopback(stdin string, args ...string) result {
	return raadmap(stdin, append(append([]string{}, quick...), args...)...)
}

// scanToJSON is scanLoopback with JSON lines asked for on standard output.
func scanToJSON(args ...string) result {
	return scanLoopback("", append([]string{"-oJ", "-"}, args...)...)
}

// wantAll fails for each phrase text lacks.
func wantAll(t *testing.T, what, text string, phrases ...string) {
	t.Helper()
	for _, phrase := range phrases {
		if !strings.Contains(text, phrase) {
			t.Errorf("%s lacks %q:\n%s", what, phrase, text)
		}
	}
}

func TestVersionAndHelp(t *testing.T) {
	for _, flag := range []string{"-version", "--version", "-V"} {
		if got := raadmap("", flag); got.code != exitOK || !strings.HasPrefix(got.stdout, "raadmap ") {
			t.Errorf("%s: code %d, output %q", flag, got.code, got.stdout)
		}
	}
	for _, flag := range []string{"-h", "--help", "-help"} {
		got := raadmap("", flag)
		if got.code != exitOK || !strings.Contains(got.stdout, "Usage: raadmap") || got.stderr != "" {
			t.Errorf("%s: code %d, stderr %q", flag, got.code, got.stderr)
		}
	}
}

func TestMistakesAreUsageErrors(t *testing.T) {
	cases := [][]string{
		{"-ports", "70000", "127.0.0.1"},
		{"-max-targets", "0", "127.0.0.1"},
		{"-rate", "0", "127.0.0.1"},
		{"-port-budget", "-1s", "127.0.0.1"},
		{"-no-such-flag"},
		{"-p", "80", "-F", "127.0.0.1"},
		{},
	}
	for _, args := range cases {
		got := raadmap("", args...)
		if got.code != exitUsage || got.stdout != "" || !strings.Contains(got.stderr, helpHint) {
			t.Errorf("%v: code %d, stdout %q, stderr %q; want a usage error and the hint", args, got.code, got.stdout, got.stderr)
		}
	}
	if got := raadmap("", "-max-targets", "4", "127.0.0.0/29"); got.code != exitError {
		t.Errorf("too many targets: code %d, stderr %q", got.code, got.stderr)
	}
}

func TestRefusedOptionsSayWhy(t *testing.T) {
	cases := map[string]string{
		"-O":       "not implemented yet",
		"--script": "not implemented yet", "-D": "out of scope", "-f": "out of scope", "--spoof-mac": "out of scope",
	}
	for flag, phrase := range cases {
		got := raadmap("", flag, "127.0.0.1")
		if got.code != exitUsage || !strings.Contains(got.stderr, phrase) || got.stdout != "" {
			t.Errorf("%s: code %d, stderr %q; want a refusal that says %q", flag, got.code, got.stderr, phrase)
		}
	}
}

func TestScanPrintsTheReadableReportByDefault(t *testing.T) {
	port := sshServer(t)
	got := scanLoopback("", "-p", port, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the report on standard output", flat(got.stdout),
		"RaadMap "+probe.Version+" scan report",
		"Scan report for 127.0.0.1",
		"Host is up",
		"PORT", "STATE", "SERVICE", "VERSION",
		port+"/tcp", "open", "ssh", "OpenSSH 9.9",
		"cpe:2.3:a:openbsd:openssh:9.9",
		"RaadMap done: 1 address scanned (1 up), 1 port each: 1 open, 0 closed, 0 filtered.",
		`Note: Vulnerabilities were not matched: no local index. Build one with "raadmap vuln update".`,
	)
	if strings.Contains(got.stdout, `{"host"`) {
		t.Errorf("JSON lines reached standard output without being asked for:\n%s", got.stdout)
	}
	if got.stderr != "" {
		t.Errorf("a complete scan needs no remarks on standard error, got %q", got.stderr)
	}
}

func TestCompatibleSpellingsRunTheSameScan(t *testing.T) {
	port := sshServer(t)
	got := scanToJSON("-sTV", "-Pn", "-T4", "--open", "-p"+port, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	if recs := portRecords(t, got.stdout); len(recs) != 1 || recs[0]["service"] != "ssh" {
		t.Errorf("records = %v", recs)
	}
}

func TestClosedPortsAreListedOnlyWhenAsked(t *testing.T) {
	open, closed := sshServer(t), closedPort(t)
	ports := open + "," + closed
	if recs := portRecords(t, scanToJSON("-p", ports, "127.0.0.1").stdout); len(recs) != 1 {
		t.Errorf("by default only the open port is reported, got %d record(s)", len(recs))
	}
	report := scanLoopback("", "-p", ports, "127.0.0.1").stdout
	wantAll(t, "the report, which still counts the closed port", report, "Not shown: 1 closed tcp port (refused)", "1 open, 1 closed")
	if strings.Contains(report, closed+"/tcp") {
		t.Errorf("the closed port has a row without being asked for:\n%s", report)
	}

	recs := portRecords(t, scanToJSON("-p", ports, "--show-closed", "--identify=false", "127.0.0.1").stdout)
	if len(recs) != 2 {
		t.Fatalf("with --show-closed want 2 records, got %d", len(recs))
	}
	states := map[any]any{}
	for _, r := range recs {
		states[r["state"]] = r["reason"]
	}
	if states["open"] != output.ReasonConnected || states["closed"] != output.ReasonRefused {
		t.Errorf("states and reasons = %v", states)
	}
	shown := scanLoopback("", "-p", ports, "--show-closed", "127.0.0.1").stdout
	wantAll(t, "the report with --show-closed", shown, closed+"/tcp", "closed")
}

func TestReasonAddsTheReasonColumn(t *testing.T) {
	got := scanLoopback("", "-p", sshServer(t), "--reason", "127.0.0.1")
	wantAll(t, "the report with --reason", got.stdout, "REASON", "connected", "Host is up: a port accepted a connection")
	plainReport := scanLoopback("", "-p", sshServer(t), "127.0.0.1")
	if strings.Contains(plainReport.stdout, "REASON") {
		t.Errorf("the reason column appeared without --reason:\n%s", plainReport.stdout)
	}
}

func TestVerbosityWritesTheReportInFullDetail(t *testing.T) {
	port := sshServer(t)
	got := scanLoopback("", "-v", "-p", port, "127.0.0.1")
	wantAll(t, "the report with -v", got.stdout, "Fingerprint:", "openssh-banner", "Evidence (the service's own words, untrusted)", `SSH-2.0-OpenSSH_9.9\r\n`)
	if standard := scanLoopback("", "-p", port, "127.0.0.1"); strings.Contains(standard.stdout, "Fingerprint:") {
		t.Errorf("the standard report carries full detail:\n%s", standard.stdout)
	}
}

func TestDiscoveryOnlyScansNoPort(t *testing.T) {
	args := []string{"-sn", "-PS" + closedPort(t), "127.0.0.1"}
	got := scanLoopback("", args...)
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the report of a discovery-only run", got.stdout, "Scan report for 127.0.0.1", "Host is up")
	if strings.Contains(got.stdout, "PORT") || strings.Contains(got.stdout, "vulnerabilities") {
		t.Errorf("a run that scans no port lists no port and matches nothing:\n%s", got.stdout)
	}
	if recs := portRecords(t, scanToJSON(args...).stdout); len(recs) != 0 {
		t.Errorf("discovery only reported %d port(s)", len(recs))
	}
}

func TestListTargetsSendsNothing(t *testing.T) {
	got := raadmap("127.0.0.9\n", "-sL", "127.0.0.0/30", "-iL", "-", "--exclude", "127.0.0.2")
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	want := "127.0.0.0\n127.0.0.1\n127.0.0.3\n127.0.0.9\n"
	if got.stdout != want {
		t.Errorf("list = %q, want %q", got.stdout, want)
	}
	if !strings.Contains(got.stderr, "4 address(es) listed (1 more excluded)") {
		t.Errorf("stderr = %q", got.stderr)
	}
}

func TestTargetsFromAFile(t *testing.T) {
	list := filepath.Join(t.TempDir(), "hosts.txt")
	if err := os.WriteFile(list, []byte("# this machine\n127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := scanToJSON("-p", sshServer(t), "-iL", list)
	if got.code != exitOK || len(portRecords(t, got.stdout)) != 1 {
		t.Errorf("exit %d, stdout %q, stderr %q", got.code, got.stdout, got.stderr)
	}
	if missing := raadmap("", "-iL", filepath.Join(t.TempDir(), "absent.txt")); missing.code != exitError {
		t.Errorf("a missing list file gave code %d", missing.code)
	}
}

func TestQuietPrintsNothingAndVerbosePrintsMore(t *testing.T) {
	port := sshServer(t)
	quiet := scanLoopback("", "-q", "-p", port, "127.0.0.1")
	if quiet.code != exitOK || quiet.stderr != "" {
		t.Errorf("-q: code %d, stderr %q", quiet.code, quiet.stderr)
	}
	wantAll(t, "standard output with -q and no results file, where the report is the result", quiet.stdout, "Scan report for 127.0.0.1")
	got := scanLoopback("", "-v", "-p", port, "127.0.0.1")
	for _, want := range []string{"Starting RaadMap", "Discovered open port " + port + "/tcp on 127.0.0.1", "timing template 3 (normal)"} {
		if !strings.Contains(strings.ToLower(got.stderr), strings.ToLower(want)) {
			t.Errorf("-v output lacks %q:\n%s", want, got.stderr)
		}
	}
}

func TestIdentificationOffReportsOpenPortsOnly(t *testing.T) {
	got := scanToJSON("--identify=false", "-p", sshServer(t), "127.0.0.1")
	recs := portRecords(t, got.stdout)
	if len(recs) != 1 || recs[0]["service"] != output.ServiceUnknown || recs[0]["product"] != nil {
		t.Errorf("records = %v", recs)
	}
}
