package output

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// These tests read the HTML report the way a browser does: they parse the
// page and walk its elements. A test that searched the text of the page
// for a word would pass on a page whose markup a service had rewritten.

// parsedPage is an HTML report as a browser's parser reads it.
type parsedPage struct {
	// elements are every element of the page, in the order they open.
	elements []*html.Node
	// text is everything the page shows, the text of its style and script
	// elements left out, with runs of white space made one space.
	text string
}

// parsePage parses a rendered report. The parser is the one browsers
// specify, so what it makes of hostile text is what a browser makes of it.
func parsePage(t *testing.T, page []byte) parsedPage {
	t.Helper()
	root, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		t.Fatalf("the page does not parse: %v", err)
	}
	var parsed parsedPage
	var shown strings.Builder
	var walk func(*html.Node, bool)
	walk = func(n *html.Node, visible bool) {
		switch n.Type {
		case html.ElementNode:
			parsed.elements = append(parsed.elements, n)
			if n.Data == "style" || n.Data == "script" {
				visible = false
			}
		case html.TextNode:
			if visible {
				shown.WriteString(n.Data + " ")
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child, visible)
		}
	}
	walk(root, true)
	parsed.text = strings.Join(strings.Fields(shown.String()), " ")
	return parsed
}

// named returns the elements of the page with the tag name.
func (p parsedPage) named(tag string) []*html.Node {
	var found []*html.Node
	for _, element := range p.elements {
		if element.Data == tag {
			found = append(found, element)
		}
	}
	return found
}

// attribute returns the value of an element's attribute and whether it has
// one of that name.
func attribute(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val, true
		}
	}
	return "", false
}

// textOfNode returns the text inside an element.
func textOfNode(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return b.String()
}

// htmlOf renders a report as HTML with the options given.
func htmlOf(t *testing.T, r Report, o TextOptions) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteReportWith(&buf, FormatHTML, r, o); err != nil {
		t.Fatalf("writing the HTML report: %v", err)
	}
	return buf.Bytes()
}

// loadingElements are the elements that make a browser fetch something,
// send something or leave the page of its own accord. The report holds
// none of them.
var loadingElements = []string{
	"img", "picture", "source", "video", "audio", "track", "iframe", "frame", "object", "embed", "link", "base", "form",
	"button", "applet", "portal", "image", "use",
}

// fetchingAttributes are the attributes that name something to fetch.
var fetchingAttributes = []string{"src", "srcset", "poster", "data", "action", "formaction", "background", "ping", "xlink:href"}

// assertSelfContained holds a page to being one file that asks a browser
// for nothing: it has the one style sheet and the one script of this
// package, allowed by a policy that names the hash of each, and no element
// or attribute that loads, sends or runs anything else.
func assertSelfContained(t *testing.T, page []byte) {
	t.Helper()
	parts, err := loadHTMLParts()
	if err != nil {
		t.Fatal(err)
	}
	parsed := parsePage(t, page)
	styles, scripts := parsed.named("style"), parsed.named("script")
	if len(styles) != 1 || textOfNode(styles[0]) != string(parts.style) {
		t.Errorf("the page has %d style elements, or its one is not this package's style sheet", len(styles))
	}
	if len(scripts) != 1 || textOfNode(scripts[0]) != string(parts.script) {
		t.Errorf("the page has %d script elements, or its one is not this package's script", len(scripts))
	}
	policies := 0
	for _, meta := range parsed.named("meta") {
		if kind, _ := attribute(meta, "http-equiv"); strings.EqualFold(kind, "Content-Security-Policy") {
			policies++
			if content, _ := attribute(meta, "content"); content != parts.policy {
				t.Errorf("the page's policy is %q, want %q", content, parts.policy)
			}
		} else if kind != "" {
			t.Errorf("the page has a meta element that acts as the header %q", kind)
		}
	}
	if policies != 1 {
		t.Errorf("the page states %d policies, want one", policies)
	}
	for _, tag := range loadingElements {
		if found := parsed.named(tag); len(found) > 0 {
			t.Errorf("the page holds %d <%s> elements; it may hold none", len(found), tag)
		}
	}
	for _, element := range parsed.elements {
		for _, a := range element.Attr {
			name := strings.ToLower(a.Key)
			if strings.HasPrefix(name, "on") || name == "style" || name == "srcdoc" {
				t.Errorf("<%s> carries the attribute %s=%q, which a browser acts on", element.Data, a.Key, a.Val)
			}
			for _, fetching := range fetchingAttributes {
				if name == fetching {
					t.Errorf("<%s> carries the attribute %s=%q, which names something to fetch", element.Data, a.Key, a.Val)
				}
			}
		}
	}
	assertLinksAreOurs(t, parsed)
}

// internalLink matches a link to a section of the page itself.
var internalLink = regexp.MustCompile(`^#host-[0-9]+$`)

// assertLinksAreOurs holds every link of a page to one of two forms: a
// section of the page itself, or the public record of a CVE identifier.
func assertLinksAreOurs(t *testing.T, parsed parsedPage) {
	t.Helper()
	for _, link := range parsed.named("a") {
		target, _ := attribute(link, "href")
		if internalLink.MatchString(target) {
			continue
		}
		id, isRecord := strings.CutPrefix(target, cveRecordPage)
		if !isRecord || !cveIdentifier.MatchString(id) || textOfNode(link) != id {
			t.Errorf("the page links to %q under the text %q; it may link only to its own sections and to CVE records", target, textOfNode(link))
		}
	}
}

func TestHTMLReportIsOneSelfContainedFile(t *testing.T) {
	for name, build := range goldenReports {
		page := htmlOf(t, build(), TextOptions{Reasons: true})
		assertSelfContained(t, page)
		for _, mark := range []string{"@import", "url(", "http-equiv=\"refresh\"", "<link", "src="} {
			if bytes.Contains(page, []byte(mark)) {
				t.Errorf("%s: the page holds %q", name, mark)
			}
		}
	}
}

// TestHTMLAssetsCannotCloseTheirElement guards the two files written into
// the page as they are: neither may hold the tag that ends its element,
// and the style sheet may name nothing to fetch.
func TestHTMLAssetsCannotCloseTheirElement(t *testing.T) {
	parts, err := loadHTMLParts()
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"style sheet": string(parts.style), "script": string(parts.script)} {
		lower := strings.ToLower(text)
		for _, mark := range []string{"</style", "</script", "<!--", "@import", "url(", "http:", "https:", "fetch(", "xmlhttprequest", "eval("} {
			if strings.Contains(lower, mark) {
				t.Errorf("the %s holds %q", name, mark)
			}
		}
	}
}

// figureOf returns the value of the figure of a page with the label.
func figureOf(t *testing.T, page htmlPage, label string) int {
	t.Helper()
	for _, figure := range page.Figures {
		if figure.Label == label {
			return figure.Value
		}
	}
	t.Fatalf("the page has no figure %q; it has %+v", label, page.Figures)
	return 0
}

// figureDetail returns the line under the figure of a page with the label.
func figureDetail(t *testing.T, page htmlPage, label string) string {
	t.Helper()
	for _, figure := range page.Figures {
		if figure.Label == label {
			return figure.Detail
		}
	}
	t.Fatalf("the page has no figure %q; it has %+v", label, page.Figures)
	return ""
}

// TestHTMLCountsAgreeWithEveryFormat holds the figures at the head of the
// page to those the readable report closes with and the XML document
// carries, for both example reports.
func TestHTMLCountsAgreeWithEveryFormat(t *testing.T) {
	for name, build := range goldenReports {
		r := build()
		page := newHTMLPage(r, TextOptions{})
		rendered := parsePage(t, htmlOf(t, r, TextOptions{}))
		for _, figure := range page.Figures {
			if shown := fmt.Sprintf("%d %s", figure.Value, figure.Label); !strings.Contains(rendered.text, shown) {
				t.Errorf("%s: the page does not show the figure %q", name, shown)
			}
		}

		var document readerRun
		if err := xml.Unmarshal(render(t, FormatXML, r), &document); err != nil {
			t.Fatal(err)
		}
		up, down := 0, 0
		for _, host := range document.Hosts {
			if host.Status.State == xmlHostUp {
				up++
			} else {
				down++
			}
		}
		if got := figureOf(t, page, plural(up, "host up", "hosts up")); got != up {
			t.Errorf("%s: %d hosts up, the XML document has %d", name, got, up)
		}
		if got := figureOf(t, page, plural(down, "host down", "hosts down")); got != down {
			t.Errorf("%s: %d hosts down, the XML document has %d", name, got, down)
		}

		// The readable report wraps its lines; its words are compared.
		text := strings.Join(strings.Fields(textOf(t, r, TextOptions{})), " ")
		if r.Stats.Ports > 0 {
			wantLines(t, text, fmt.Sprintf("%d open, %d closed, %d filtered", r.Stats.Open, r.Stats.Closed, r.Stats.Filtered))
		}
		others := r.Stats.SCTPPorts+r.Stats.Protocols > 0
		switch udp := r.Stats.UDP; {
		case r.Stats.UDPPorts == 0 && others:
			if got := figureOf(t, page, plural(r.Stats.Open, "open TCP port", "open TCP ports")); got != r.Stats.Open {
				t.Errorf("%s: %d open TCP ports, the scan counted %d", name, got, r.Stats.Open)
			}
		case r.Stats.UDPPorts == 0:
			if got := figureOf(t, page, plural(r.Stats.Open, "open port", "open ports")); got != r.Stats.Open {
				t.Errorf("%s: %d open ports, the scan counted %d", name, got, r.Stats.Open)
			}
		default:
			wantLines(t, text, fmt.Sprintf("%d open, %d closed, %d filtered, %d open|filtered", udp.Open, udp.Closed, udp.Filtered, udp.OpenFiltered))
			if got := figureOf(t, page, plural(udp.Open, "open UDP port", "open UDP ports")); got != udp.Open {
				t.Errorf("%s: %d open UDP ports, the scan counted %d", name, got, udp.Open)
			}
			if r.Stats.Ports > 0 {
				if got := figureOf(t, page, plural(r.Stats.Open, "open TCP port", "open TCP ports")); got != r.Stats.Open {
					t.Errorf("%s: %d open TCP ports, the scan counted %d", name, got, r.Stats.Open)
				}
			}
		}
		c := count(r.Records)
		if c.open > 0 {
			wantLines(t, text, fmt.Sprintf("%d identified, %d of them with a version; %d not identified", c.identified, c.versioned, c.unidentified))
			if got := figureOf(t, page, plural(c.identified, "service identified", "services identified")); got != c.identified {
				t.Errorf("%s: %d services identified, the readable report says %d", name, got, c.identified)
			}
		}
		if c.vulnerabilities == 0 {
			continue
		}
		wantLines(t, text, fmt.Sprintf("%d known to be exploited; %d not confirmed by a test", c.exploited, c.unconfirmed))
		if got := figureOf(t, page, plural(c.vulnerabilities, "vulnerability matched", "vulnerabilities matched")); got != c.vulnerabilities {
			t.Errorf("%s: %d vulnerabilities matched, the readable report says %d", name, got, c.vulnerabilities)
		}
		if c.scoped > 0 {
			split := fmt.Sprintf("%d may apply to the services found; %d client-side or needing a module", c.vulnerabilities-c.scoped, c.scoped)
			wantLines(t, text, split)
			if detail := figureDetail(t, page, plural(c.vulnerabilities, "vulnerability matched", "vulnerabilities matched")); !strings.Contains(detail, split) {
				t.Errorf("%s: the figure of vulnerabilities says %q, not the readable report's split %q", name, detail, split)
			}
		}
		if got := figureOf(t, page, "known to be exploited"); got != c.exploited {
			t.Errorf("%s: %d known to be exploited, the readable report says %d", name, got, c.exploited)
		}
		listed, exploited := 0, 0
		for _, band := range page.Severities {
			listed, exploited = listed+band.Count, exploited+band.Exploited
		}
		lines := bytes.Count(render(t, FormatJSONLines, r), []byte(`"match":`))
		if listed != lines || exploited != c.exploited {
			t.Errorf("%s: the bands hold %d vulnerabilities, %d known to be exploited; the JSON lines list %d and the count is %d",
				name, listed, exploited, lines, c.exploited)
		}
	}
}

// notShownAsWritten are the fields whose text the page does not show as it
// stands, each for the reason given.
var notShownAsWritten = map[string]string{
	"Record.Host":           "the host's section names it once for all its ports",
	"Record.IP":             "the host's section gives the address once",
	"Evidence.Label":        "the page words the same warning above the answers",
	"Vulnerability.Match":   "the page words how a match was made",
	"Vulnerability.Scope":   "the page words a scope",
	"RuledOut.Scope":        "the page words a scope",
	"Neighbour.AddressKind": "the page says what the kind means for the maker",
	"Caveat.Kind":           "the sentence of the caveat is shown",
	"Caveat.Reason":         "the sentence of the caveat ends with it",
	"Report.Notes":          "a note is shown with a capital first letter",
	"Record.Info":           "the version column leaves out what the distribution build already says",
	"Report.Plan":           "the code of the plan serves a run that continues a scan, which reads the JSON lines",
	"Report.Stylesheet":     "a stylesheet is named for the XML document alone",
}

// stringsOf walks a value and returns every string it holds, by the field
// that holds it ("Type.Field").
func stringsOf(v reflect.Value, field string, found map[string][]string) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			stringsOf(v.Elem(), field, found)
		}
	case reflect.String:
		if v.String() != "" {
			found[field] = append(found[field], v.String())
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			stringsOf(v.Index(i), field, found)
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			stringsOf(key, field, found)
			stringsOf(v.MapIndex(key), field, found)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			stringsOf(v.Field(i), v.Type().Name()+"."+v.Type().Field(i).Name, found)
		}
	}
}

// TestHTMLShowsEveryDetail holds the page to showing every text the full
// report holds: each name, banner, identifier, algorithm, header and note.
// A field added to a record tomorrow fails here until the page shows it or
// the list above says why it does not.
func TestHTMLShowsEveryDetail(t *testing.T) {
	r := fullReport()
	rendered := parsePage(t, htmlOf(t, r, TextOptions{Reasons: true}))
	found := map[string][]string{}
	stringsOf(reflect.ValueOf(r), "", found)
	if len(found) < 60 {
		t.Fatalf("only %d fields with text found; the walk is broken", len(found))
	}
	var missing []string
	for field, values := range found {
		if notShownAsWritten[field] != "" {
			continue
		}
		for _, value := range values {
			shown := strings.Join(strings.Fields(Sanitise(value)), " ")
			if field == "Evidence.Data" {
				// An answer is quoted when it is recorded, and its
				// backslashes are those of its escapes.
				shown = strings.Join(strings.Fields(Printable(value)), " ")
			}
			if !strings.Contains(rendered.text, shown) {
				missing = append(missing, fmt.Sprintf("%s %q", field, value))
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("the page does not show:\n%s", strings.Join(missing, "\n"))
	}
	wantLines(t, rendered.text, "localhost (127.0.0.1)", "Debian 4", "client-side", "needs ngx_http_mp4_module",
		"Known exploited", "likelihood 94.2%", "version match, not confirmed", "confirmed by a test",
		"applies only on Windows; ruled out because", "(EXPIRED", "self-signed", "post-quantum",
		"Not shown: 990 closed tcp ports (refused).", "telnet?", "tls/http", "9.6p1 Debian 4 (protocol 2.0")
}

// TestHTMLOrderIsTheReportingOrder checks that the vulnerabilities of a
// port are listed as every other format lists them: those known to be
// exploited first.
func TestHTMLOrderIsTheReportingOrder(t *testing.T) {
	rec := fixtureSSH()
	view := newHTMLVulnerabilities(rec)
	var got []string
	for _, group := range view.Groups {
		for _, entry := range group.Entries {
			got = append(got, entry.ID)
		}
	}
	var want []string
	for _, v := range Sorted(rec.Vulnerabilities) {
		want = append(want, v.ID)
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the page lists %v, the reporting order is %v", got, want)
	}
	if first := view.Groups[0].Entries[0]; !first.KnownExploited {
		t.Errorf("the first entry, %s, is not known to be exploited", first.ID)
	}
}

// TestHTMLAlwaysSaysWhyAPortIsInItsState checks that the page carries the
// column that says why each port is in its state, and says what shows an
// address to be up, whether or not --reason was given: a report handed to
// someone else should carry both.
func TestHTMLAlwaysSaysWhyAPortIsInItsState(t *testing.T) {
	for _, reasons := range []bool{false, true} {
		rendered := parsePage(t, htmlOf(t, fullReport(), TextOptions{Reasons: reasons}))
		if !strings.Contains(rendered.text, "State Reason Service") {
			t.Errorf("with reasons %v the column is missing", reasons)
		}
		if !strings.Contains(rendered.text, "filtered "+ReasonUnreachable) {
			t.Errorf("with reasons %v no reason is shown beside a state", reasons)
		}
		if !strings.Contains(rendered.text, "Host is up: ") {
			t.Errorf("with reasons %v the page does not say what shows a host to be up", reasons)
		}
		for _, cell := range rendered.named("td") {
			if span, spans := attribute(cell, "colspan"); spans && span != "9" {
				t.Errorf("with reasons %v a row of detail spans %s columns, want 9", reasons, span)
			}
		}
	}
}

// TestHTMLSetsTheSourcesNoticesApart checks that a notice a source asks for
// is shown once, in the section of the sources, and that every other note
// stays among the notes.
func TestHTMLSetsTheSourcesNoticesApart(t *testing.T) {
	page := newHTMLPage(fullReport(), TextOptions{})
	if len(page.Notices) != 1 || page.Notices[0] != fixtureNotice {
		t.Errorf("the notices are %q", page.Notices)
	}
	if len(page.Notes) != 1 || !strings.HasPrefix(page.Notes[0], "Vulnerabilities were matched") {
		t.Errorf("the notes are %q", page.Notes)
	}
	if len(page.Caveats) != 3 {
		t.Errorf("the page has %d caveats, want 3", len(page.Caveats))
	}
	rendered := parsePage(t, htmlOf(t, fullReport(), TextOptions{}))
	if got := strings.Count(rendered.text, fixtureNotice); got != 1 {
		t.Errorf("the notice is shown %d times, want once", got)
	}
}

// TestHTMLLeavesOutSilentHostsLikeTheReadableReport scans a range in which
// most addresses did not answer: past the limit none of them gets a row,
// and the page says how many were left out, as the readable report does.
func TestHTMLLeavesOutSilentHostsLikeTheReadableReport(t *testing.T) {
	r := Report{Stats: Stats{Hosts: 13, Ports: 1}}
	r.Stats.HostDetails = append(r.Stats.HostDetails, Host{IP: "127.0.0.1", Up: true, Closed: 1})
	for i := range 12 {
		r.Stats.HostDetails = append(r.Stats.HostDetails, Host{IP: fmt.Sprintf("127.0.1.%d", i+1), Filtered: 1})
	}
	page := newHTMLPage(r, TextOptions{})
	if len(page.Hosts) != 1 || !strings.Contains(page.NotListed, "12 addresses that did not answer") {
		t.Errorf("%d hosts listed, and the page says %q", len(page.Hosts), page.NotListed)
	}
	if up, down := figureOf(t, page, "host up"), figureOf(t, page, "hosts down"); up != 1 || down != 12 {
		t.Errorf("the figures are %d up and %d down, want 1 and 12", up, down)
	}
	if page := newHTMLPage(r, TextOptions{MaxSilentHosts: -1}); len(page.Hosts) != 13 || page.NotListed != "" {
		t.Errorf("with no limit %d hosts are listed, want 13", len(page.Hosts))
	}
}

func TestRecordPageLinksOnlyACVEIdentifier(t *testing.T) {
	linked := map[string]string{
		"CVE-2024-6387":    "https://www.cve.org/CVERecord?id=CVE-2024-6387",
		"CVE-2099-1234567": "https://www.cve.org/CVERecord?id=CVE-2099-1234567",
	}
	for id, want := range linked {
		if got := recordPage(id); got != want {
			t.Errorf("recordPage(%q) = %q, want %q", id, got, want)
		}
	}
	for _, id := range []string{
		"", "cve-2024-6387", "CVE-2024-638", "CVE-24-6387", " CVE-2024-6387", "CVE-2024-6387 ", "CVE-2024-6387\n",
		"CVE-2024-6387&x=1", "CVE-2024-6387#x", "CVE-2024-6387/../x", `CVE-2024-6387" onclick="x`, "javascript:alert(1)",
		"https://example.test/CVE-2024-6387", "GHSA-aaaa-bbbb-cccc", "CVE-2024-63870000000000000000000",
	} {
		if got := recordPage(id); got != "" {
			t.Errorf("recordPage(%q) = %q, want no link", id, got)
		}
	}
}

func TestSeverityClassIsAlwaysOneOfOurOwnWords(t *testing.T) {
	cases := map[string]string{
		"critical": severityCritical, "HIGH": severityHigh, " Medium ": severityMedium, "low": severityLow,
		"": severityUnrated, "none": severityUnrated, `high" onmouseover="x`: severityUnrated, "sev-critical kev": severityUnrated,
	}
	for severity, want := range cases {
		if got := severityClass(severity); got != want {
			t.Errorf("severityClass(%q) = %q, want %q", severity, got, want)
		}
	}
	for state, want := range map[string]string{StateOpen: "open", StateClosed: "closed", StateFiltered: "filtered", "": "other", `open" x="`: "other"} {
		if got := stateClass(state); got != want {
			t.Errorf("stateClass(%q) = %q, want %q", state, got, want)
		}
	}
}

// TestHTMLLeftOutNoteIsASentenceOfItsOwn checks the line under a list the
// scan's limit cut: a whole sentence that opens with a capital, counts what
// was left out and how to list it, and sends the reader to no other file.
func TestHTMLLeftOutNoteIsASentenceOfItsOwn(t *testing.T) {
	shown := []Vulnerability{{ID: "CVE-2099-0001"}}
	for _, c := range []struct {
		matched, scoped int
		want            string
	}{
		{3, 0, `The scan's limit left 2 more matches out of this list; none of them is known to be exploited. Scan with "--vuln-limit 0" to list every one.`},
		{2, 1, `The scan's limit left 1 more match out of this list, one client-side or needing a module; it is not known to be exploited. Scan with "--vuln-limit 0" to list every one.`},
	} {
		got := htmlLeftOutNote(c.matched, c.scoped, shown)
		if got != c.want {
			t.Errorf("%d matched, %d scoped: %q, want %q", c.matched, c.scoped, got, c.want)
		}
		for _, other := range []string{"JSON", "XML", "readable report"} {
			if strings.Contains(got, other) {
				t.Errorf("the note sends the reader to another file: %q", got)
			}
		}
	}
	if got := htmlLeftOutNote(1, 0, shown); got != "" {
		t.Errorf("a list that left nothing out has the note %q", got)
	}
}
