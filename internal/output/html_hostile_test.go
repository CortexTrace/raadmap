package output

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// These tests give the HTML report text written to attack a browser, in
// every field a scanned host can fill, and hold the page to showing it as
// text and doing nothing else with it.

// ownedMark is what the hostile text tries to leave on a page: an
// attribute on the root element and a new title. Finding either in a
// browser means text of a scan ran as script.
const (
	ownedAttribute = "data-raadmap-owned"
	ownedTitle     = "owned by a banner"
	ownedScript    = `document.documentElement.setAttribute('` + ownedAttribute + `','1');document.title='` + ownedTitle + `'`
)

// htmlHostile is text a scanned service might send to attack whoever opens
// the report in a browser. It tries, in turn: to close the cell and the
// attribute it is written in; a script element; elements whose event
// handlers run without a click; an element that fetches; to close the
// page's title, style sheet and script and begin its own; a link with a
// script address; a style that hides the page; a template action; a
// comment and a character reference that decode to markup; and a base
// address for every link of the page.
const htmlHostile = `"'></td></tr></table><script>` + ownedScript + `</script>` +
	`<img src=x onerror="` + ownedScript + `"><svg onload="` + ownedScript + `"></svg>` +
	`<body onload="` + ownedScript + `"><iframe src="http://192.0.2.1/"></iframe>` +
	`<link rel=stylesheet href="http://192.0.2.1/x.css"><base href="http://192.0.2.1/">` +
	`</title></style></script><script>` + ownedScript + `</script><style>*{display:none}body{background:url(http://192.0.2.1/x)}</style>` +
	`<a href="javascript:` + ownedScript + `">click</a><a href="http://192.0.2.1/">out</a>` +
	`<meta http-equiv="refresh" content="0;url=http://192.0.2.1/">` +
	`<form action="http://192.0.2.1/"><input name=q autofocus onfocus="` + ownedScript + `"></form>` +
	`{{.Script}}{{template "entries" .}}<!-- --!> ]]> &lt;script&gt; &#60;script&#62; <script> ` +
	`" onmouseover="` + ownedScript + `" style="position:fixed;inset:0" x="` +
	"\x00\x1b[2J\u202e\u2066 `${alert(1)}` javascript:alert(1) data:text/html,<script>alert(1)</script> end"

// htmlHostileIDs are vulnerability identifiers written to become a link
// the page must not make.
var htmlHostileIDs = []string{
	"javascript:alert(1)", `CVE-2024-6387" onclick="alert(1)`, "CVE-2024-6387/../../evil", "https://192.0.2.1/CVE-2024-6387",
	"CVE-2024-6387\n", "data:text/html,x",
}

// hostileCase is one report filled with hostile text, and the same report
// filled the same way with a harmless word, so that the two pages differ in
// their text alone.
type hostileCase struct {
	name             string
	report, harmless Report
}

// htmlHostileCases returns the full report with hostile text in every
// string a scan can fill: the general text every format is held to and the
// text written for a browser, each once in every field and once keeping
// the fields that steer the layout.
func htmlHostileCases() []hostileCase {
	var cases []hostileCase
	texts := []struct{ name, text string }{{"terminal and file formats", hostile}, {"browser markup", htmlHostile}}
	keeps := []struct {
		name string
		keep map[string]bool
	}{{"in every field", nil}, {"layout kept", layoutFields}}
	for _, text := range texts {
		for _, keep := range keeps {
			c := hostileCase{name: text.name + ", " + keep.name, report: fullReport(), harmless: fullReport()}
			poison(reflect.ValueOf(&c.report).Elem(), text.text, keep.keep)
			poison(reflect.ValueOf(&c.harmless).Elem(), "harmless", keep.keep)
			cases = append(cases, c)
		}
	}
	return cases
}

// shape lists the elements of a page in order, each with the names of its
// attributes: everything about the page but its text.
func shape(page parsedPage) []string {
	list := make([]string, len(page.elements))
	for i, element := range page.elements {
		names := make([]string, len(element.Attr))
		for j, a := range element.Attr {
			names[j] = a.Key
		}
		list[i] = element.Data + "[" + strings.Join(names, " ") + "]"
	}
	return list
}

// TestHTMLShowsHostileTextAsText renders each hostile report and checks
// that the page is still one self-contained file, that its elements are
// exactly those of the same report filled with a harmless word, and that
// the hostile text is on the page as text.
func TestHTMLShowsHostileTextAsText(t *testing.T) {
	for _, c := range htmlHostileCases() {
		report := c.report
		t.Run(c.name, func(t *testing.T) {
			for _, reasons := range []bool{false, true} {
				options := TextOptions{Reasons: reasons, MaxSilentHosts: -1}
				page := htmlOf(t, report, options)
				assertPrintable(t, page, "\n")
				assertSelfContained(t, page)
				hostilePage, harmlessPage := parsePage(t, page), parsePage(t, htmlOf(t, c.harmless, options))
				if got, want := shape(hostilePage), shape(harmlessPage); !reflect.DeepEqual(got, want) {
					t.Errorf("hostile text changed the elements of the page: %d elements, want %d", len(got), len(want))
				}
				shown := strings.Join(strings.Fields(Sanitise(report.Records[0].Product)), " ")
				if !strings.Contains(hostilePage.text, shown) {
					t.Errorf("the hostile product is not on the page as text")
				}
				if titles := hostilePage.named("title"); len(titles) != 1 || textOfNode(titles[0]) != "RaadMap scan report" {
					t.Errorf("the page's title was changed")
				}
			}
		})
	}
}

// TestHTMLMakesNoLinkFromAHostileIdentifier gives vulnerabilities
// identifiers written to become a script address or to leave the site of
// the public records, and checks that none is linked.
func TestHTMLMakesNoLinkFromAHostileIdentifier(t *testing.T) {
	rec := scopedRecord()
	rec.Vulnerabilities = nil
	for _, id := range htmlHostileIDs {
		rec.Vulnerabilities = append(rec.Vulnerabilities, Vulnerability{ID: id, Score: 5, Match: MatchVersion})
		rec.RuledOut = append(rec.RuledOut, RuledOut{ID: id, KnownExploited: true, Condition: "applies only on Windows"})
	}
	rec.Vulnerabilities = append(rec.Vulnerabilities, Vulnerability{ID: "CVE-2099-8001", Score: 9, Match: MatchVersion})
	page := htmlOf(t, reportOf(rec), TextOptions{})
	assertSelfContained(t, page)
	links := parsePage(t, page).named("a")
	external := 0
	for _, link := range links {
		if target, _ := attribute(link, "href"); !internalLink.MatchString(target) {
			external++
			if target != cveRecordPage+"CVE-2099-8001" {
				t.Errorf("the page links to %q", target)
			}
			if rel, _ := attribute(link, "rel"); !strings.Contains(rel, "noreferrer") || !strings.Contains(rel, "noopener") {
				t.Errorf("the link to %q does not withhold the page it came from: rel=%q", target, rel)
			}
		}
	}
	if external != 1 {
		t.Errorf("the page has %d links that leave it, want the one real identifier", external)
	}
}

// browserEnv names the browser the test below runs, as the path of a
// Chrome or Chromium program. The test is skipped without it: it starts
// another program, which the rest of the suite never does.
const browserEnv = "RAADMAP_BROWSER"

// browserWait is how long the browser may take to load a page from disc.
const browserWait = 60 * time.Second

// TestABrowserRunsNothingOfAHostileReport opens each hostile report in a
// real browser, with scripts on, and reads back the page as the browser
// holds it after loading. The hostile text sets an attribute on the root
// element and changes the title if any of it runs; the test fails when
// either is found, when the browser holds an element the file does not, or
// when an element gained an attribute a browser acts on.
//
// The page's own policy would stop such a script as well. So that the test
// proves the escaping and not the policy, it reads the elements too: a
// script element or a handler attribute made of hostile text is a failure
// whether or not it was allowed to run.
//
// The browser is given no way out: every name resolves to nothing and
// every connection goes to a closed port of this machine. Run it with
//
//	RAADMAP_BROWSER=/path/to/chrome go test ./internal/output -run Browser
func TestABrowserRunsNothingOfAHostileReport(t *testing.T) {
	browser := os.Getenv(browserEnv)
	if browser == "" {
		t.Skipf("set %s to the path of Chrome or Chromium to run this test", browserEnv)
	}
	for _, c := range htmlHostileCases() {
		report := c.report
		t.Run(c.name, func(t *testing.T) {
			page := htmlOf(t, report, TextOptions{Reasons: true, MaxSilentHosts: -1})
			file := filepath.Join(t.TempDir(), "report.html")
			if err := os.WriteFile(file, page, 0o600); err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(t.Context(), browser,
				"--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
				"--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions",
				"--proxy-server=127.0.0.1:9", "--host-resolver-rules=MAP * ~NOTFOUND",
				"--user-data-dir="+t.TempDir(), "--virtual-time-budget=2000", "--dump-dom", "file://"+file)
			command.WaitDelay = browserWait
			loaded, err := command.Output()
			if err != nil {
				t.Fatalf("the browser failed: %v", err)
			}
			if strings.Contains(string(loaded), ownedAttribute+`="`) || strings.Contains(string(loaded), "<title>"+ownedTitle) {
				t.Fatalf("text of the scan ran as script in the browser")
			}
			assertSelfContained(t, loaded)
			inBrowser, inFile := parsePage(t, loaded), parsePage(t, page)
			if len(inBrowser.elements) != len(inFile.elements) {
				t.Errorf("the browser holds %d elements, the file %d", len(inBrowser.elements), len(inFile.elements))
			}
			// The page's own script shows the box that narrows the hosts,
			// when there is more than one. Seeing it shown proves the
			// browser ran scripts at all.
			hostRows := 0
			for _, row := range inBrowser.named("tr") {
				if _, isHost := attribute(row, "data-host"); isHost {
					hostRows++
				}
			}
			for _, element := range inBrowser.elements {
				id, _ := attribute(element, "id")
				if _, hidden := attribute(element, "hidden"); id == "filter" && hidden && hostRows > 1 {
					t.Errorf("the page's own script did not run, so this test would not see a hostile one run either")
				}
			}
			if roots := inBrowser.named("html"); len(roots) != 1 || len(roots[0].Attr) != 1 {
				t.Errorf("the root element gained an attribute in the browser")
			}
			shown := strings.Join(strings.Fields(Sanitise(report.Records[0].Product)), " ")
			if !strings.Contains(inBrowser.text, shown) {
				t.Errorf("the browser does not show the hostile product as text")
			}
		})
	}
}
