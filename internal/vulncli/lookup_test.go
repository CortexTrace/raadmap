package vulncli

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/terminal"
)

// TestLookupVariants checks the other ways to ask and the answers that are
// not a list.
func TestLookupVariants(t *testing.T) {
	h := newHarness(t)
	h.update()
	base := []string{"lookup", "-dir", h.indexDir, "-db", h.dbDir}
	with := func(args ...string) []string { return append(append([]string{}, base...), args...) }

	if status := h.run(with("-os", "Debian", "OpenSSH", "9.6p1")...); status != ExitOK || !strings.Contains(h.stdout.String(), "CVE-2099-10004") || !strings.Contains(h.stdout.String(), "5 matched.") {
		t.Errorf("-os Debian: exit %d\n%s", status, h.stdout.String())
	}
	if status := h.run(with("Apache", "httpd", "2.4.49")...); status != ExitOK || !strings.Contains(h.stdout.String(), "CVE-2099-20001") {
		t.Errorf("a product name of two words: exit %d\n%s", status, h.stdout.String())
	}
	if status := h.run(with("-cpe", "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*")...); status != ExitOK || !strings.Contains(h.stdout.String(), "4 matched.") {
		t.Errorf("-cpe with the version in the name: exit %d\n%s", status, h.stdout.String())
	}
	if status := h.run(with("-cpe", "cpe:2.3:a:openbsd:openssh", "9.8p1")...); status != ExitOK || !strings.Contains(h.stdout.String(), "1 matched.") {
		t.Errorf("-cpe with the version after it: exit %d\n%s", status, h.stdout.String())
	}
	if status := h.run(with("-limit", "1", "OpenSSH", "9.6p1")...); status != ExitOK || !strings.Contains(h.stdout.String(), "4 matched. Listed: 1, those known to be exploited first. Not listed: 3; none of them is known to be exploited. Use -limit 0 for all.") || strings.Contains(h.stdout.String(), "CVE-2099-10002") {
		t.Errorf("-limit 1: exit %d\n%s", status, h.stdout.String())
	}
	if status := h.run(with("Apache httpd", "2.4.70")...); status != ExitOK || !strings.Contains(h.stdout.String(), "No published vulnerability in the index matches") {
		t.Errorf("no match: exit %d\n%s", status, h.stdout.String())
	}
	if status := h.run(with("-cpe", "cpe:2.3:a:example:other", "1.0")...); status != ExitOK || !strings.Contains(h.stdout.String(), "was not built for this product") {
		t.Errorf("a product outside the index: exit %d\n%s", status, h.stdout.String())
	}

	if status := h.run(with("-json", "OpenSSH", "9.6p1")...); status != ExitOK {
		t.Fatalf("-json exited %d: %s", status, h.stderr.String())
	}
	var report lookupReport
	if err := json.Unmarshal(h.stdout.Bytes(), &report); err != nil {
		t.Fatalf("-json output does not parse: %v\n%s", err, h.stdout.String())
	}
	if report.Total != 4 || report.Conditional != 1 || !report.Covered || len(report.Vulnerabilities) != 4 || report.Vulnerabilities[0].ID != "CVE-2099-10001" || report.Vulnerabilities[0].Match != "version" || report.Vulnerabilities[0].Confirmed {
		t.Errorf("-json report = %+v", report)
	}
}

// TestLookupEditions checks vulnerabilities published for one edition or
// build of a product: left out and counted by default, listed when
// -edition names the edition or the product's own name states it.
func TestLookupEditions(t *testing.T) {
	h := newHarness(t)
	h.update()
	base := []string{"lookup", "-dir", h.indexDir, "-db", h.dbDir}
	with := func(args ...string) []string { return append(append([]string{}, base...), args...) }

	if status := h.run(with("Apache httpd", "2.4.49")...); status != ExitOK {
		t.Fatalf("lookup exited %d: %s", status, h.stderr.String())
	}
	plain := h.stdout.String()
	if !strings.Contains(plain, "2 matched.") || !strings.Contains(plain, "Left out: 3 published as applying only to one edition or build") || strings.Contains(plain, "CVE-2099-20003") {
		t.Errorf("with no edition known, edition-only records must be counted and left out:\n%s", plain)
	}

	if status := h.run(with("-edition", "Enterprise", "Apache httpd", "2.4.53")...); status != ExitOK {
		t.Fatalf("-edition exited %d: %s", status, h.stderr.String())
	}
	enterprise := h.stdout.String()
	for _, want := range []string{"edition or build: enterprise", "CVE-2099-20003", "CVE-2099-20005", "CVE-2099-20006", "4 matched.", "Left out: 1 published"} {
		if !strings.Contains(enterprise, want) {
			t.Errorf("-edition enterprise lacks %q:\n%s", want, enterprise)
		}
	}
	if strings.Contains(enterprise, "CVE-2099-20004") {
		t.Errorf("a plug-in for another program must stay out:\n%s", enterprise)
	}

	if status := h.run(with("-json", "Example Server (community edition)", "2.4.56")...); status != ExitOK {
		t.Fatalf("edition from the product name exited %d: %s", status, h.stderr.String())
	}
	var report lookupReport
	if err := json.Unmarshal(h.stdout.Bytes(), &report); err != nil {
		t.Fatalf("-json output does not parse: %v\n%s", err, h.stdout.String())
	}
	ids := make([]string, 0, len(report.Vulnerabilities))
	for _, v := range report.Vulnerabilities {
		ids = append(ids, v.ID)
	}
	if want := []string{"CVE-2099-20006", "CVE-2099-20002"}; !slices.Equal(ids, want) || !slices.Equal(report.Editions, []string{"community"}) || report.Conditional != 3 {
		t.Errorf("edition from the name: %v, editions %v, %d left out; want %v, [community], 3", ids, report.Editions, report.Conditional, want)
	}

	if status := h.run(with("-edition", "community,enterprise", "-limit", "0", "Apache httpd", "2.4.53")...); status != ExitOK || !strings.Contains(h.stdout.String(), "edition or build: community, enterprise") || !strings.Contains(h.stdout.String(), "4 matched.") {
		t.Errorf("two editions: exit %d\n%s", status, h.stdout.String())
	}
	for _, bad := range []string{"two words", "semi;colon", strings.Repeat("x", 200)} {
		if status := h.run(with("-edition", bad, "Apache httpd", "2.4.49")...); status != ExitUsage || h.stderr.Len() == 0 {
			t.Errorf("-edition %q: exit %d, want a refusal", bad, status)
		}
	}
}

// TestHeadline checks the one-line form of a vulnerability, including a
// likelihood too small to print as a rounded percentage.
func TestHeadline(t *testing.T) {
	cases := []struct {
		v    output.Vulnerability
		want string
	}{
		{output.Vulnerability{ID: "CVE-2099-1", Severity: "high", Score: 8.1, KnownExploited: true, Likelihood: 0.6231, Published: "2099-01-01"},
			"CVE-2099-1  high 8.1  known exploited  likelihood 62.3%  published 2099-01-01"},
		{output.Vulnerability{ID: "CVE-2099-2", Severity: "critical", Score: 9.8, Likelihood: 0.00043}, "CVE-2099-2  critical 9.8  likelihood under 0.1%"},
		{output.Vulnerability{ID: "CVE-2099-3", Likelihood: 0.001}, "CVE-2099-3  likelihood 0.1%"},
		{output.Vulnerability{ID: "CVE-2099-4"}, "CVE-2099-4"},
	}
	for _, c := range cases {
		if got := headline(c.v); got != c.want {
			t.Errorf("headline = %q, want %q", got, c.want)
		}
	}
}

// TestAMatchIsColouredAsInTheScansReport writes a match's first line with
// colour asked for: its identifier and severity are in the colour of the
// severity band and its mark of a match known to be exploited in its own,
// as the scan's report paints them, and with the colours taken out the
// line is headline's, word for word.
func TestAMatchIsColouredAsInTheScansReport(t *testing.T) {
	var out bytes.Buffer
	e := env{stdout: &out, colours: &terminal.Colours{Mode: colour.Always}}
	v := output.Vulnerability{ID: "CVE-2099-0001", Severity: "critical", Score: 9.8, KnownExploited: true}
	e.writeHeadline(v)
	for _, want := range []string{"\x1b[1;35mCVE-2099-0001\x1b[0m", "\x1b[1;35mcritical 9.8\x1b[0m", "\x1b[1;7;31mknown exploited\x1b[0m"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the line %q lacks %q", out.String(), want)
		}
	}
	if got := colour.Strip(out.String()); got != headline(v)+"\n" {
		t.Errorf("with its colours taken out the line is %q, want %q", got, headline(v))
	}
}
