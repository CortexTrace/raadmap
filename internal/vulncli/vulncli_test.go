package vulncli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/vuln"
)

// TestUpdateStatusLookup walks the three commands in order.
func TestUpdateStatusLookup(t *testing.T) {
	h := newHarness(t)
	h.env.getenv = func(name string) string {
		if name == vuln.APIKeyEnv {
			return testKey
		}
		return ""
	}
	if status := h.run("status", "-dir", h.indexDir); status != ExitFailed || !strings.Contains(h.stdout.String(), "No finished index") {
		t.Errorf("status before any update: exit %d, %q", status, h.stdout.String())
	}

	h.update()
	if out := h.stdout.String(); !strings.Contains(out, "Index updated") || !strings.Contains(out, "12 vulnerabilities for 2 product identifiers") {
		t.Errorf("update summary = %q", out)
	}
	progress := h.stderr.String()
	for _, want := range []string{"[1/2] a:apache:http_server: 7 records", "[2/2] a:openbsd:openssh: 6 records", "an API key is set", "about 1 minute", vuln.NVDNotice, "known exploited: 1 record marked from the catalogue", "scores for 4 records"} {
		if !strings.Contains(progress, want) {
			t.Errorf("update progress lacks %q:\n%s", want, progress)
		}
	}
	if strings.Contains(progress+h.stdout.String(), testKey) {
		t.Error("the API key was printed")
	}
	for i, key := range h.keys {
		if isNVD := i < 2; isNVD != (key == testKey) {
			t.Errorf("request %d carried key %q", i, key)
		}
	}

	if status := h.run("status", "-dir", h.indexDir); status != ExitOK {
		t.Fatalf("status exited %d: %s", status, h.stderr.String())
	}
	for _, want := range []string{"12 vulnerabilities for 2 product identifiers", "nvd", "kev", "epss", "catalogue version 2099.01.02", vuln.NVDNotice, vuln.MatchNotice} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, h.stdout.String())
		}
	}
	// A source that states no detail (the NVD here) leaves its column
	// empty, and its line must still end with its last word.
	for _, line := range strings.Split(h.stdout.String(), "\n") {
		if strings.TrimRight(line, " \t") != line {
			t.Errorf("a line of the status ends with a space: %q", line)
		}
	}

	if status := h.run("lookup", "-dir", h.indexDir, "-db", h.dbDir, "OpenSSH", "9.6p1"); status != ExitOK {
		t.Fatalf("lookup exited %d: %s", status, h.stderr.String())
	}
	out := h.stdout.String()
	for _, want := range []string{
		"OpenSSH 9.6p1", "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*",
		"CVE-2099-10001  high 8.1  known exploited  likelihood 62.3%  published 2099-01-01",
		"A made-up race in the example server lets a remote client run code before sign-in.",
		"4 matched.", "Left out: 1 published as applying only to one edition or build of the product, only together with another product such as one operating system, or with no release named; none of them is known to be exploited.", vuln.MatchNotice,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lookup lacks %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "CVE-2099-10001") > strings.Index(out, "CVE-2099-10002") {
		t.Errorf("the known-exploited record must come first:\n%s", out)
	}
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("control characters reached the terminal: %q", out)
	}
}

// TestMistakesAreRefused checks that a wrong command line is refused with
// a message and status 2, never silently ignored.
func TestMistakesAreRefused(t *testing.T) {
	h := newHarness(t)
	h.update()
	cases := map[string][]string{
		"no command":             {},
		"unknown command":        {"scan"},
		"unknown flag":           {"update", "-dir", h.indexDir, "-fast"},
		"update with argument":   {"update", "-dir", h.indexDir, "now"},
		"status with argument":   {"status", "-dir", h.indexDir, "now"},
		"lookup without version": {"lookup", "-dir", h.indexDir, "-db", h.dbDir, "OpenSSH"},
		"lookup unknown product": {"lookup", "-dir", h.indexDir, "-db", h.dbDir, "Nonesuch", "1.0"},
		"lookup protocol":        {"lookup", "-dir", h.indexDir, "-db", h.dbDir, "HTTP server", "1.0"},
		"lookup bad cpe":         {"lookup", "-dir", h.indexDir, "-db", h.dbDir, "-cpe", "openssh", "1.0"},
		"lookup cpe no version":  {"lookup", "-dir", h.indexDir, "-db", h.dbDir, "-cpe", "cpe:2.3:a:openbsd:openssh"},
		"lookup unknown system":  {"lookup", "-dir", h.indexDir, "-db", h.dbDir, "-os", "Plan9", "OpenSSH", "9.6p1"},
		"lookup negative limit":  {"lookup", "-dir", h.indexDir, "-db", h.dbDir, "-limit", "-1", "OpenSSH", "9.6p1"},
	}
	for name, args := range cases {
		if status := h.run(args...); status != ExitUsage || h.stderr.Len() == 0 {
			t.Errorf("%s: exit %d with message %q, want exit %d and a message", name, status, h.stderr.String(), ExitUsage)
		}
	}
	if status := h.run("unknown\x1b[2Jcommand"); status != ExitUsage || strings.Contains(h.stderr.String(), "\x1b") {
		t.Errorf("an escape sequence in a mistyped command must not be echoed: %q", h.stderr.String())
	}
	// The flag package repeats a flag it does not know as it was typed.
	// Its message leaves through the one writer like every other line.
	if status := h.run("status", "-fast\x1b[2J"); status != ExitUsage || strings.Contains(h.stderr.String(), "\x1b") ||
		!strings.Contains(h.stderr.String(), `-fast\x1b[2J`) {
		t.Errorf("an escape sequence in a mistyped flag must be written out, not echoed: exit %d, %q", status, h.stderr.String())
	}
}

// TestHelp checks that help is printed and is not an error.
func TestHelp(t *testing.T) {
	h := newHarness(t)
	if status := h.run("help"); status != ExitOK || !strings.Contains(h.stdout.String(), "raadmap vuln <command>") {
		t.Errorf("help: exit %d, %q", status, h.stdout.String())
	}
	for _, command := range []string{"update", "status", "lookup"} {
		if status := h.run(command, "-h"); status != ExitOK || !strings.Contains(h.stderr.String(), "Usage: raadmap vuln "+command) || !strings.Contains(h.stderr.String(), "-dir") {
			t.Errorf("%s -h: exit %d, %q", command, status, h.stderr.String())
		}
	}
}

// TestFailuresAreReported checks commands that cannot finish.
func TestFailuresAreReported(t *testing.T) {
	h := newHarness(t)
	if status := h.run("lookup", "-dir", h.indexDir, "-db", h.dbDir, "OpenSSH", "9.6p1"); status != ExitFailed || !strings.Contains(h.stderr.String(), "vuln update") {
		t.Errorf("lookup with no index: exit %d, %q", status, h.stderr.String())
	}
	if status := h.run("update", "-dir", h.indexDir, "-db", filepath.Join(h.dbDir, "missing")); status != ExitFailed || h.stderr.Len() == 0 {
		t.Errorf("update with no table: exit %d, %q", status, h.stderr.String())
	}
	h.env.endpoints.KEV = strings.Replace(h.env.endpoints.KEV, "/kev", "/missing", 1)
	if status := h.run("update", "-dir", h.indexDir, "-db", h.dbDir, "-q"); status != ExitFailed || !strings.Contains(h.stderr.String(), "404") || !strings.Contains(h.stderr.String(), "Run the update again to continue") {
		t.Errorf("update with a source missing: exit %d, %q", status, h.stderr.String())
	}
	if status := h.run("status", "-dir", h.indexDir); status != ExitFailed || !strings.Contains(h.stdout.String(), "was interrupted after 2 of 2 product identifiers") {
		t.Errorf("status after an interrupted update: exit %d, %q", status, h.stdout.String())
	}
	if status := h.run("update", "-dir", h.indexDir, "-db", h.dbDir, "-no-kev"); status != ExitOK || !strings.Contains(h.stderr.String(), "kept from the interrupted update") {
		t.Errorf("update continuing without the catalogue: exit %d, %q", status, h.stderr.String())
	}
}

// TestFreshIndexAndForce checks the two-hour rule from the command line.
func TestFreshIndexAndForce(t *testing.T) {
	h := newHarness(t)
	h.update()
	requests := len(h.keys)
	if status := h.run("update", "-dir", h.indexDir, "-db", h.dbDir); status != ExitOK || !strings.Contains(h.stdout.String(), "up to date") {
		t.Errorf("second update: exit %d, %q", status, h.stdout.String())
	}
	if len(h.keys) != requests {
		t.Error("an up-to-date index must cause no request")
	}
	if status := h.run("update", "-dir", h.indexDir, "-db", h.dbDir, "-force", "-q"); status != ExitOK || !strings.Contains(h.stdout.String(), "Index updated") || h.stderr.Len() != 0 {
		t.Errorf("forced quiet update: exit %d, stdout %q, stderr %q", status, h.stdout.String(), h.stderr.String())
	}
}

// TestStatusJSONAndStaleness checks the machine-readable status and the
// note on an old index.
func TestStatusJSONAndStaleness(t *testing.T) {
	h := newHarness(t)
	h.update()
	if status := h.run("status", "-dir", h.indexDir, "-json"); status != ExitOK {
		t.Fatalf("status -json exited %d", status)
	}
	var report statusReport
	if err := json.Unmarshal(h.stdout.Bytes(), &report); err != nil {
		t.Fatalf("status -json does not parse: %v", err)
	}
	if !report.Present || report.Stale || report.Manifest == nil || report.Manifest.Vulnerabilities != 12 || report.Interrupted != nil {
		t.Errorf("status report = %+v", report)
	}
	h.env.now = func() time.Time { return time.Now().Add(vuln.StaleAfter + time.Hour) }
	if status := h.run("status", "-dir", h.indexDir); status != ExitOK || !strings.Contains(h.stdout.String(), "more than 7 days old") {
		t.Errorf("status of an old index: exit %d, %q", status, h.stdout.String())
	}
	if status := h.run("lookup", "-dir", h.indexDir, "-db", h.dbDir, "OpenSSH", "9.6p1"); status != ExitOK || !strings.Contains(h.stdout.String(), "more than a week old") {
		t.Errorf("lookup in an old index: exit %d, %q", status, h.stdout.String())
	}
}

// TestIndexDirFromEnvironment checks the environment variable.
func TestIndexDirFromEnvironment(t *testing.T) {
	h := newHarness(t)
	h.env.getenv = func(name string) string {
		if name == vuln.DirEnv {
			return h.indexDir
		}
		return ""
	}
	if status := h.run("update", "-db", h.dbDir, "-q"); status != ExitOK {
		t.Fatalf("update exited %d: %s", status, h.stderr.String())
	}
	if _, err := vuln.Open(h.indexDir); err != nil {
		t.Errorf("the index must be in the directory the environment names: %v", err)
	}
}

// TestHelpers checks the small printing helpers.
func TestHelpers(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -1234: "-1,234"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
	for n, want := range map[int]string{0: "0 records", 1: "1 record", 2500: "2,500 records"} {
		if got := plural(n, "record"); got != want {
			t.Errorf("plural(%d) = %q, want %q", n, got, want)
		}
	}
	if got := plural(3, "vulnerability"); got != "3 vulnerabilities" {
		t.Errorf("plural = %q", got)
	}
	for d, want := range map[time.Duration]string{-time.Hour: "0 minutes", 90 * time.Second: "1 minute", 5 * time.Hour: "5 hours", 49 * time.Hour: "2 days"} {
		if got := age(d); got != want {
			t.Errorf("age(%v) = %q, want %q", d, got, want)
		}
	}
}
