package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// hostile is text a scanned service might send to attack whoever reads the
// report: terminal escape sequences (clear the screen, set the window title),
// a NUL and a delete, a C1 control sequence introducer, characters that
// reorder or hide text, bytes that are not UTF-8, line breaks followed by
// lines that imitate each format, and the characters each format gives
// meaning to. It holds no replacement character, so finding one in the XML
// would show a field reached the encoder without being sanitised.
const hostile = "\x1b[2J\x1b]0;owned\x07\x00\x7f\u009b31m\u202e\u2066\u2028\u2029\ufeff\u00ad\xff\xfe" +
	"\r\nScan report for forged (192.0.2.1)\n31337/tcp open forged\n" +
	"Host: 192.0.2.1 (forged)\tPorts: 31337/open/tcp//forged///, 31338/open/tcp//forged///\tStatus: Up\n" +
	`{"record":"host","ip":"192.0.2.1"}` + "\n" +
	`</service><port protocol="tcp" portid="31337"/> <!-- --> ]]> "'&<> -- ` + "\U000e0001\ufffe end"

// hostileAsJSON is hostile as a JSON reader gets it back: JSON cannot carry
// bytes that are not UTF-8, so each of the two becomes a replacement
// character; everything else is exact.
var hostileAsJSON = strings.ReplaceAll(hostile, "\xff\xfe", "\ufffd\ufffd")

// poison sets every string in v to text, every list of strings to two such
// strings and every map of strings to one such entry, except the fields keep
// names (as "Type.Field").
func poison(v reflect.Value, text string, keep map[string]bool) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			poison(v.Elem(), text, keep)
		}
	case reflect.String:
		v.SetString(text)
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.String {
			v.Set(reflect.ValueOf([]string{text, text + "2"}))
			return
		}
		for i := range v.Len() {
			poison(v.Index(i), text, keep)
		}
	case reflect.Map:
		if v.Type().Elem().Kind() == reflect.String {
			v.Set(reflect.ValueOf(map[string]string{text: text}))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if !keep[v.Type().Name()+"."+v.Type().Field(i).Name] && v.Field(i).CanSet() {
				poison(v.Field(i), text, keep)
			}
		}
	}
}

// layoutFields are the fields that steer the layout of a report (address,
// state, service and protocol). A report poisoned everywhere else still
// prints every section, around hostile values.
var layoutFields = map[string]bool{
	"Host.IP": true, "Record.IP": true, "Record.State": true, "Record.Service": true, "Record.Protocol": true,
}

// hostileReports returns the full report poisoned twice over: once with every
// string hostile, and once keeping the fields that steer the layout (address,
// state and service), so every section is still printed around hostile
// values.
func hostileReports() map[string]Report {
	everything := fullReport()
	poison(reflect.ValueOf(&everything).Elem(), hostile, nil)
	steered := fullReport()
	poison(reflect.ValueOf(&steered).Elem(), hostile, layoutFields)
	return map[string]Report{"everything": everything, "steered": steered}
}

// assertPrintable fails when out holds anything but printable characters and
// the separators the format itself writes.
func assertPrintable(t *testing.T, out []byte, separators string) {
	t.Helper()
	if !utf8.Valid(out) {
		t.Fatal("output is not valid UTF-8")
	}
	for _, r := range string(out) {
		if !unicode.IsPrint(r) && !strings.ContainsRune(separators, r) {
			t.Fatalf("output holds the unprintable character %U", r)
		}
	}
}

// textOptionSets are the ways the text report can be asked for; hostile text
// must be held by every one of them. Each lists every address, so the
// headings can be counted.
var textOptionSets = []TextOptions{
	{Detail: DetailStandard, MaxSilentHosts: -1},
	{Detail: DetailBrief, MaxSilentHosts: -1},
	{Detail: DetailFull},
	{Detail: DetailStandard, Reasons: true, MaxSilentHosts: -1},
	{Detail: DetailFull, Reasons: true, Width: 40},
}

func TestTextReportIsSafeForATerminal(t *testing.T) {
	for name, r := range hostileReports() {
		for _, options := range textOptionSets {
			var buf bytes.Buffer
			if err := WriteText(&buf, r, options); err != nil {
				t.Fatal(err)
			}
			assertPrintable(t, buf.Bytes(), "\n")
			hosts := 0
			for _, line := range strings.Split(buf.String(), "\n") {
				if strings.HasPrefix(line, "Scan report for ") {
					hosts++
				}
				if strings.HasPrefix(line, "Scan report for forged") || strings.HasPrefix(line, "31337/tcp") {
					t.Errorf("%s: a service's text began a line of its own: %q", name, line)
				}
			}
			if want := len(groupByHost(r)); hosts != want {
				t.Errorf("%s: %d host headings for %d hosts", name, hosts, want)
			}
		}
	}
}

// taintWord is a word a service might repeat, with spaces between, so that
// wherever one of its values wraps the next line starts with the word.
const taintWord = "ZZTAINT"

// Widths the wrapping test tries: from narrower than any label to wider than
// the default, in steps that are not a multiple of the word's length.
const (
	taintMinWidth = 20
	taintMaxWidth = 170
	taintStep     = 7
)

// TestServiceTextNeverStartsALineOfTheReport fills every string a service can
// influence with words separated by spaces and checks, at many widths, that
// no line starting with such a word starts at an indent where the report
// starts lines of its own. Otherwise a reverse name such as "x Scan report
// for forged (192.0.2.1)" could wrap into a line that reads as a heading.
// Two kinds of line are left out by design: a quoted answer, which sits at
// quoteIndent under a title saying whose words it is, and the row of a
// vulnerability or of a record that was ruled out, which begins with its
// identifier from the vulnerability database.
func TestServiceTextNeverStartsALineOfTheReport(t *testing.T) {
	keep := map[string]bool{"Vulnerability.ID": true, "RuledOut.ID": true}
	for field := range layoutFields {
		keep[field] = true
	}
	r := fullReport()
	poison(reflect.ValueOf(&r).Elem(), strings.TrimSpace(strings.Repeat(taintWord+" ", 40)), keep)
	for width := taintMinWidth; width <= taintMaxWidth; width += taintStep {
		for _, options := range textOptionSets {
			options.Width = width
			var buf bytes.Buffer
			if err := WriteText(&buf, r, options); err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(buf.String(), "\n") {
				words := strings.TrimLeft(line, " ")
				indent := len(line) - len(words)
				if strings.HasPrefix(words, taintWord) && indent != quoteIndent && slices.Contains(ownIndents, indent) {
					t.Fatalf("width %d, options %+v: a service's text starts a line at indent %d: %q", width, options, indent, line)
				}
			}
		}
	}
}

func TestXMLReportStaysWellFormed(t *testing.T) {
	for name, r := range hostileReports() {
		out := render(t, FormatXML, r)
		assertPrintable(t, out, "\n")
		if bytes.ContainsRune(out, utf8.RuneError) {
			t.Errorf("%s: a field reached the XML encoder without being sanitised", name)
		}
		dec := xml.NewDecoder(bytes.NewReader(out))
		counts := map[string]int{}
		for {
			token, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: the document does not parse: %v", name, err)
			}
			if start, ok := token.(xml.StartElement); ok && start.Name.Space == "" {
				counts[start.Name.Local]++
			}
		}
		wantPorts := len(r.Records)
		if counts[xmlRootName] != 1 || counts["host"] != len(groupByHost(r)) || counts["port"] != wantPorts {
			t.Errorf("%s: %d roots, %d hosts and %d ports; hostile text added or removed an element",
				name, counts[xmlRootName], counts["host"], counts["port"])
		}
	}
}

// grepOwnLabels are the labels a host's line gives its fields, besides
// Ports, whose entries are checked one by one.
var grepOwnLabels = []string{"Host", "Ignored State", "OS", "Hardware Address", "Found By", "Status"}

// grepPort is the shape of one port inside the Ports field.
var grepPort = regexp.MustCompile(`^\d+/[^/]*/[^/]*//[^/]*//[^/]*/$`)

func TestGrepReportKeepsToTheLinesOfItsHosts(t *testing.T) {
	for name, r := range hostileReports() {
		out := render(t, FormatGrep, r)
		assertPrintable(t, out, "\n\t")
		lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		hosts := groupByHost(r)
		// Each host has its status line and at most one line more.
		status, detail := statusLines(lines)
		if len(status) != len(hosts) || len(detail) > len(hosts) {
			t.Fatalf("%s: %d status lines and %d others for %d hosts", name, len(status), len(detail), len(hosts))
		}
		for _, line := range lines[1 : len(lines)-1] {
			for i, field := range strings.Split(line, "\t") {
				label, value, _ := strings.Cut(field, ": ")
				switch {
				case i == 0 && label != "Host":
					t.Errorf("%s: a line does not begin with Host: %q", name, line)
				case label == "Ports":
					for _, entry := range strings.Split(value, grepPortSeparator) {
						if !grepPort.MatchString(entry) {
							t.Errorf("%s: malformed port entry %q", name, entry)
						}
					}
				case !slices.Contains(grepOwnLabels, label):
					t.Errorf("%s: hostile text began a field of its own: %q", name, field)
				}
			}
			if strings.Contains(line, "31337/open/tcp") {
				t.Errorf("%s: hostile text kept the shape of a port somewhere on a host's line", name)
			}
			// A tool that searches the whole line for a field must find
			// only the line's own: one Host, one Status, at most one Ports.
			for label, most := range map[string]int{"Host: ": 1, "Status: ": 1, "Ports: ": 1, "Hardware Address: ": 1, "Found By: ": 1} {
				if got := strings.Count(line, label); got > most {
					t.Errorf("%s: %q appears %d times on a host's line; hostile text imitates a field", name, label, got)
				}
			}
		}
	}
}

func TestJSONLinesAreSafeAndExact(t *testing.T) {
	for name, r := range hostileReports() {
		out := render(t, FormatJSONLines, r)
		assertPrintable(t, out, "\n")
		lines := bytes.Split(bytes.TrimSuffix(out, []byte("\n")), []byte("\n"))
		if want := len(r.Records) + len(r.Stats.HostDetails) + len(r.Caveats); len(lines) != want {
			t.Fatalf("%s: %d lines, want %d", name, len(lines), want)
		}
		var first Record
		if err := json.Unmarshal(lines[0], &first); err != nil {
			t.Fatalf("%s: a line is not JSON: %v", name, err)
		}
		if first.Product != hostileAsJSON {
			t.Errorf("%s: product did not survive the round trip:\n got %q\nwant %q", name, first.Product, hostileAsJSON)
		}
	}
}

// TestAJSONDocumentIsSafeAndExact holds the JSON form of a command's answer
// (WriteJSONDocument) to the promise of the JSON lines, since both leave
// through one encoding: a document of several lines whose every string is
// hostile holds nothing a terminal acts on, and decodes to the exact text.
// It is one document, so the line a hostile value imitates is still inside
// a string: the document parses whole, to the value it was written from.
func TestAJSONDocumentIsSafeAndExact(t *testing.T) {
	answer := struct {
		Name  string            `json:"name"`
		Words []string          `json:"words"`
		Named map[string]string `json:"named"`
	}{Name: hostile, Words: []string{hostile, "plain"}, Named: map[string]string{hostile: hostile}}
	var buf bytes.Buffer
	if err := WriteJSONDocument(&buf, answer); err != nil {
		t.Fatal(err)
	}
	assertPrintable(t, buf.Bytes(), "\n")
	if lines := bytes.Count(buf.Bytes(), []byte("\n")); lines < 5 || !bytes.HasSuffix(buf.Bytes(), []byte("}\n")) {
		t.Errorf("the document has %d line(s); want it indented over several and ended with a line feed:\n%s", lines, buf.String())
	}
	back := answer
	back.Name, back.Words, back.Named = "", nil, nil
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("the document is not JSON: %v\n%s", err, buf.String())
	}
	if back.Name != hostileAsJSON || len(back.Words) != 2 || back.Words[0] != hostileAsJSON || back.Words[1] != "plain" ||
		len(back.Named) != 1 || back.Named[hostileAsJSON] != hostileAsJSON {
		t.Errorf("the document did not survive the round trip:\n got %q\nwant every hostile string as %q", back, hostileAsJSON)
	}
}

// hostileModuleScopes are scope values that begin as a module scope does and
// go on with hostile text. The matcher builds a scope only from names the
// components table validated, but a record can also come from a file or a
// program that fills it by hand, so the reports must hold whatever follows
// the prefix: a module list that is hostile throughout, a harmless module
// followed by a hostile one, and a list of nothing but separators.
var hostileModuleScopes = []string{
	ScopeModulePrefix + hostile,
	ScopeModulePrefix + "mod_one" + ScopeModuleSeparator + hostile,
	ScopeModulePrefix + strings.Repeat(ScopeModuleSeparator, 5) + hostile + ScopeModuleSeparator,
	ScopeModulePrefix + strings.Repeat("mod_long_", 2000),
}

// hostileScopeReport is a report of one port whose vulnerabilities carry the
// given scope: one known to be exploited, which is listed at the head of the
// list with its scope on its own line, and one that is not, which is listed
// under the line that explains module scopes.
func hostileScopeReport(scope string) Report {
	rec := scopedRecord()
	rec.Vulnerabilities = []Vulnerability{
		{ID: "CVE-2099-8001", Score: 5.0, Match: MatchVersion, Scope: scope},
		{ID: "CVE-2099-8002", Score: 4.0, Match: MatchVersion, Scope: scope, KnownExploited: true},
	}
	return reportOf(rec)
}

// TestAHostileModuleScopeIsHeldByEveryFormat checks that a scope beginning
// "module:" cannot write a control character, a line of its own or an
// element of its own into any format, and that the JSON lines carry it
// exactly.
func TestAHostileModuleScopeIsHeldByEveryFormat(t *testing.T) {
	for i, scope := range hostileModuleScopes {
		if ScopeKind(scope) != ScopeKindModule {
			t.Fatalf("case %d must read as a module scope, or it tests nothing", i)
		}
		report := hostileScopeReport(scope)

		for _, options := range textOptionSets {
			var buf bytes.Buffer
			if err := WriteText(&buf, report, options); err != nil {
				t.Fatal(err)
			}
			assertPrintable(t, buf.Bytes(), "\n")
			for _, line := range strings.Split(buf.String(), "\n") {
				if strings.HasPrefix(line, "Scan report for forged") || strings.HasPrefix(line, "31337/tcp") {
					t.Errorf("case %d: the scope began a line of its own: %q", i, line)
				}
			}
			for _, id := range []string{"CVE-2099-8001", "CVE-2099-8002"} {
				// The brief report lists no vulnerabilities; every other
				// lists each once.
				if got := strings.Count(buf.String(), id); got > 1 || got == 0 && options.Detail != DetailBrief {
					t.Errorf("case %d, %+v: %s is listed %d times, want once", i, options, id, got)
				}
			}
		}

		document := render(t, FormatXML, report)
		assertPrintable(t, document, "\n")
		if bytes.ContainsRune(document, utf8.RuneError) {
			t.Errorf("case %d: the scope reached the XML encoder without being sanitised", i)
		}
		var parsed struct {
			Ports []struct {
				Vulnerabilities []struct {
					Scope string `xml:"scope,attr"`
				} `xml:"portdetail>vulnerability"`
			} `xml:"host>ports>port"`
		}
		if err := xml.Unmarshal(document, &parsed); err != nil {
			t.Fatalf("case %d: the XML does not parse: %v", i, err)
		}
		if len(parsed.Ports) != 1 || len(parsed.Ports[0].Vulnerabilities) != 2 {
			t.Errorf("case %d: the scope added or removed an element: %+v", i, parsed)
		}

		lines := render(t, FormatJSONLines, report)
		assertPrintable(t, lines, "\n")
		rows := bytes.Split(bytes.TrimSuffix(lines, []byte("\n")), []byte("\n"))
		if want := len(report.Records) + len(report.Stats.HostDetails); len(rows) != want {
			t.Fatalf("case %d: %d JSON lines, want %d", i, len(rows), want)
		}
		var port Record
		if err := json.Unmarshal(rows[0], &port); err != nil {
			t.Fatalf("case %d: a line is not JSON: %v", i, err)
		}
		want := strings.ReplaceAll(scope, "\xff\xfe", "��")
		if len(port.Vulnerabilities) != 2 || port.Vulnerabilities[0].Scope != want {
			t.Errorf("case %d: the scope did not survive the round trip", i)
		}

		if grep := render(t, FormatGrep, report); bytes.Contains(grep, []byte("mod_")) || bytes.Contains(grep, []byte("forged")) {
			t.Errorf("case %d: the line form carries no vulnerabilities, so no scope", i)
		}
	}
}
