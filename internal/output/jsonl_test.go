package output

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// jsonLinesOf renders a report as JSON lines and returns the lines.
// renderLines renders a report as JSON lines and returns what follows the
// line that opens the run: the ports, the hosts and the caveats. It fails
// the test when the first line is not that line.
func renderLines(t *testing.T, report Report) []byte {
	t.Helper()
	first, rest, _ := bytes.Cut(render(t, FormatJSONLines, report), []byte("\n"))
	var opening runLine
	if err := json.Unmarshal(first, &opening); err != nil || opening.Record != runRecordKind {
		t.Fatalf("the JSON lines do not open with the line of the run: %s", first)
	}
	return rest
}

func jsonLinesOf(t *testing.T, report Report) [][]byte {
	t.Helper()
	return bytes.Split(bytes.TrimSuffix(renderLines(t, report), []byte("\n")), []byte("\n"))
}

func TestJSONLinesArePortsThenHostsThenCaveats(t *testing.T) {
	report := fullReport()
	lines := jsonLinesOf(t, report)
	if want := len(report.Records) + len(report.Stats.HostDetails) + len(report.Caveats); len(lines) != want {
		t.Fatalf("%d lines, want %d", len(lines), want)
	}
	for i, rec := range report.Records {
		var got Record
		if err := json.Unmarshal(lines[i], &got); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, rec) {
			t.Errorf("line %d does not decode to its record:\n got %+v\nwant %+v", i, got, rec)
		}
		if bytes.Contains(lines[i], []byte(`"record"`)) {
			t.Errorf("a port's line carries a record key: %s", lines[i])
		}
	}
	for i, host := range report.Stats.HostDetails {
		line := lines[len(report.Records)+i]
		if !bytes.HasPrefix(line, []byte(`{"record":"host","ip":`)) {
			t.Errorf("a host's line should begin with the record key: %s", line)
		}
		var got Host
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, host) {
			t.Errorf("host line does not decode to its host:\n got %+v\nwant %+v", got, host)
		}
	}
	if len(report.Caveats) == 0 {
		t.Fatal("the full report has no caveat, so nothing here shows how one is written")
	}
	for i, caveat := range report.Caveats {
		line := lines[len(report.Records)+len(report.Stats.HostDetails)+i]
		if !bytes.HasPrefix(line, []byte(`{"record":"caveat","kind":`)) {
			t.Errorf("a caveat's line should begin with the record key: %s", line)
		}
		var got Caveat
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, caveat) {
			t.Errorf("caveat line does not decode to its caveat:\n got %+v\nwant %+v", got, caveat)
		}
	}
}

// TestARunWithNoCaveatWritesNoCaveatLine covers the ordinary run, in which
// nothing went wrong: its JSON lines end with the last host, as they always
// have, and a reader that looks for a caveat finds none.
func TestARunWithNoCaveatWritesNoCaveatLine(t *testing.T) {
	report := fullReport()
	report.Caveats = nil
	lines := jsonLinesOf(t, report)
	if want := len(report.Records) + len(report.Stats.HostDetails); len(lines) != want {
		t.Fatalf("%d lines, want %d: the ports and the hosts and nothing after them", len(lines), want)
	}
	if out := renderLines(t, report); bytes.Contains(out, []byte(`"record":"caveat"`)) {
		t.Errorf("a run with no caveat wrote a caveat's line:\n%s", out)
	}
}

func TestWriteCaveat(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf).WriteCaveat(NeighbourTablePartial(3)); err != nil {
		t.Fatal(err)
	}
	want := `{"record":"caveat","kind":"neighbour-table-partial","unread_rows":3,"text":"At least 3 row(s) of the neighbour table are in a form ` +
		`RaadMap could not read and were passed over: a device in one of them can be missed. The rest of the table was read."}` + "\n"
	if buf.String() != want {
		t.Errorf("caveat line = %s want %s", buf.String(), want)
	}
}

// TestPortLinesAreUnchanged pins the port record to the encoding it has
// always had, so readers of earlier output keep working.
func TestPortLinesAreUnchanged(t *testing.T) {
	rec := fixtureRedirect()
	var buf bytes.Buffer
	if err := NewWriter(&buf).Write(rec); err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		t.Fatal(err)
	}
	if buf.String() != plain.String() {
		t.Errorf("a printable record changed its encoding:\n got %s\nwant %s", buf.String(), plain.String())
	}
}

func TestJSONEscapesWhatDoesNotPrint(t *testing.T) {
	// Printable text in any script stays as it is; the delete character, a C1
	// control, a right-to-left override and an unprintable character beyond
	// the basic plane become escapes.
	rec := Record{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Product: "caf\u00e9 \x7f\u009b\u202e\U000e0001 \u65e5\u672c"}
	var buf bytes.Buffer
	if err := NewWriter(&buf).Write(rec); err != nil {
		t.Fatal(err)
	}
	want := `"product":"caf` + "\u00e9" + ` \u007f\u009b\u202e\udb40\udc01 ` + "\u65e5\u672c" + `"`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("line = %s\nwant it to hold %s", buf.String(), want)
	}
	assertPrintable(t, buf.Bytes(), "\n")
	var back Record
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back.Product != rec.Product {
		t.Errorf("the escaped line decodes to %q (%v), want %q", back.Product, err, rec.Product)
	}
}

func TestWriteHost(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf).WriteHost(Host{IP: "127.0.0.1", Up: true, Open: 1}); err != nil {
		t.Fatal(err)
	}
	if want := `{"record":"host","ip":"127.0.0.1","up":true,"open":1,"closed":0,"filtered":0}` + "\n"; buf.String() != want {
		t.Errorf("host line = %s want %s", buf.String(), want)
	}
}
