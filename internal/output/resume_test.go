package output

import (
	"bytes"
	"encoding/xml"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// This file holds the JSON lines to being readable again by the program
// that wrote them, which is what continuing a scan depends on, and the
// other things a report gained with that: the line that opens a run, the
// stylesheet an XML document may name, and what the readable report says
// of an address the scan was not done with.

func TestJSONLinesReadBackAsTheyWereWritten(t *testing.T) {
	report := fullReport()
	earlier, err := ReadJSONLines(bytes.NewReader(render(t, FormatJSONLines, report)))
	if err != nil {
		t.Fatal(err)
	}
	want := RunInfoOf(report)
	if !reflect.DeepEqual(earlier.Run, want) {
		t.Errorf("the run read back:\n got %+v\nwant %+v", earlier.Run, want)
	}
	if earlier.Run.Scanner != RunScanner || earlier.Run.Layout != RunLayout || earlier.Run.Plan != report.Plan {
		t.Errorf("the line that opens the run: %+v", earlier.Run)
	}
	if !reflect.DeepEqual(earlier.Hosts, report.Stats.HostDetails) {
		t.Errorf("the hosts read back differ:\n got %+v\nwant %+v", earlier.Hosts, report.Stats.HostDetails)
	}
	if !reflect.DeepEqual(earlier.Caveats, report.Caveats) {
		t.Errorf("the caveats read back differ:\n got %+v\nwant %+v", earlier.Caveats, report.Caveats)
	}
	// A record read back and written again gives the line it was read
	// from, so nothing a port's line holds is lost on the way.
	again := report
	again.Records, again.Stats.HostDetails, again.Caveats = earlier.Records, earlier.Hosts, earlier.Caveats
	if !bytes.Equal(render(t, FormatJSONLines, again), render(t, FormatJSONLines, report)) {
		t.Error("the JSON lines written from what was read back differ from those read")
	}
	if len(earlier.Records) != len(report.Records) {
		t.Errorf("%d port lines read back, want %d", len(earlier.Records), len(report.Records))
	}
}

func TestOnlyRaadMapsOwnJSONLinesAreReadBack(t *testing.T) {
	ours := string(render(t, FormatJSONLines, smallReport()))
	_, portLines, _ := strings.Cut(ours, "\n")
	cases := map[string]string{
		"an empty file":                     "",
		"a readable report":                 string(render(t, FormatText, smallReport())),
		"an XML report":                     string(render(t, FormatXML, smallReport())),
		"JSON lines without the first line": portLines,
		"another program's JSON lines":      `{"record":"run","scanner":"another","layout":1,"args":["x"]}` + "\n",
		"a layout this version cannot read": `{"record":"run","scanner":"raadmap","layout":99,"args":["raadmap"]}` + "\n",
		"a JSON document that is no object": "[1,2,3]\n",
	}
	for name, text := range cases {
		if _, err := ReadJSONLines(strings.NewReader(text)); !errors.Is(err, ErrNotJSONLines) {
			t.Errorf("%s: got %v, want ErrNotJSONLines", name, err)
		}
	}
	// A line in the middle that cannot be read is an error of its own.
	spoilt := strings.Replace(ours, "\n", "\nnot JSON\n", 1)
	if _, err := ReadJSONLines(strings.NewReader(spoilt)); err == nil || errors.Is(err, ErrNotJSONLines) || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("a spoilt line in the middle: %v, want an error that names line 2", err)
	}
}

func TestALastLineCutOffIsLeftOut(t *testing.T) {
	whole := render(t, FormatJSONLines, fullReport())
	// Cut in the middle of the last line, as a program that was killed
	// while writing leaves a file.
	cut := whole[:len(whole)-20]
	earlier, err := ReadJSONLines(bytes.NewReader(cut))
	if err != nil {
		t.Fatal(err)
	}
	full, _ := ReadJSONLines(bytes.NewReader(whole))
	if got, want := len(earlier.Caveats), len(full.Caveats)-1; got != want {
		t.Errorf("%d caveats read from the cut file, want %d: the line that was cut off left out and nothing else", got, want)
	}
	if len(earlier.Records) != len(full.Records) || len(earlier.Hosts) != len(full.Hosts) {
		t.Error("lines before the cut were lost")
	}
}

func TestTheLastRunOfAFileIsTheOneReadBack(t *testing.T) {
	first, second := smallReport(), fullReport()
	var file bytes.Buffer
	file.Write(render(t, FormatJSONLines, first))
	file.Write(render(t, FormatJSONLines, second))
	earlier, err := ReadJSONLines(&file)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(earlier.Run.Args, second.Args) || len(earlier.Records) != len(second.Records) || len(earlier.Hosts) != len(second.Stats.HostDetails) {
		t.Errorf("read back: args %q, %d ports, %d hosts; want those of the last run alone", earlier.Run.Args, len(earlier.Records), len(earlier.Hosts))
	}
}

func TestTheRunLineIsWrittenOnceAndOnlyWhenThereIsSomethingToWrite(t *testing.T) {
	report := smallReport()
	var streamed bytes.Buffer
	lines := NewRunWriter(&streamed, RunInfoOf(report))
	if streamed.Len() != 0 {
		t.Fatalf("a writer that was given nothing wrote %q", streamed.String())
	}
	for _, record := range report.Records {
		if err := lines.Write(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := lines.Finish(report); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(streamed.Bytes(), render(t, FormatJSONLines, report)) {
		t.Errorf("lines written port by port and closed differ from the lines of the finished report:\n%s", streamed.String())
	}
	if n := strings.Count(streamed.String(), `"record":"run"`); n != 1 {
		t.Errorf("the line that opens the run was written %d times", n)
	}
	// A run with nothing to report still says which run it was.
	var empty bytes.Buffer
	if err := NewRunWriter(&empty, RunInfoOf(report)).Finish(Report{}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(empty.String(), "\n") != 1 || !strings.HasPrefix(empty.String(), `{"record":"run","scanner":"raadmap"`) {
		t.Errorf("the lines of a run with nothing to report: %q", empty.String())
	}
}

func TestTheXMLDocumentNamesAStylesheetOnlyWhenGivenOne(t *testing.T) {
	report := smallReport()
	if document := string(render(t, FormatXML, report)); strings.Contains(document, "xml-stylesheet") {
		t.Error("a report with no stylesheet names one")
	}
	report.Stylesheet = "https://example.test/raadmap.xsl"
	document := render(t, FormatXML, report)
	lines := strings.Split(string(document), "\n")
	if want := `<?xml-stylesheet href="https://example.test/raadmap.xsl" type="text/xsl"?>`; len(lines) < 3 || lines[1] != want {
		t.Errorf("the second line of the document is %q, want %q", lines[1], want)
	}
	if !strings.HasPrefix(lines[0], "<?xml ") || !strings.HasPrefix(lines[2], "<!DOCTYPE") {
		t.Errorf("the stylesheet is not between the declaration and the document type: %q", lines[:3])
	}
	if err := xml.Unmarshal(document, new(readerRun)); err != nil {
		t.Errorf("the document with a stylesheet does not parse: %v", err)
	}
}

func TestAHostileStylesheetAddressCannotBreakTheDocument(t *testing.T) {
	for _, address := range []string{
		`x.xsl"?><evil/><?y z="`,
		"a.xsl\x1b[31m\x00\n-->",
		`<&>'"`,
	} {
		report := smallReport()
		report.Stylesheet = address
		document := render(t, FormatXML, report)
		assertPrintable(t, document, "\n")
		var run readerRun
		if err := xml.Unmarshal(document, &run); err != nil {
			t.Errorf("%q: the document does not parse: %v", address, err)
		}
		if strings.Contains(string(document), "<evil/>") {
			t.Errorf("%q: the address ended its instruction and wrote an element", address)
		}
		if n := strings.Count(string(document), "?>"); n != 2 {
			t.Errorf("%q: the document holds %d instruction endings, want the declaration's and the stylesheet's", address, n)
		}
	}
}

func TestTheReadableReportSaysWhatWasLearntOfTheWaitWhenAskedForReasons(t *testing.T) {
	report := fullReport()
	plain := string(render(t, FormatText, report))
	if strings.Contains(plain, "Answer wait:") {
		t.Error("the plain report prints the answer wait unasked")
	}
	const want = "Answer wait: 156 ms for a shortened try (smoothed round trip 118 ms, variance 9.5 ms, from 1000 answers). " +
		answerWaitTCPRule + " " + answerWaitPromise
	for name, opts := range map[string]TextOptions{"--reason": {Reasons: true}, "full detail": {Detail: DetailFull}} {
		var out bytes.Buffer
		if err := WriteReportWith(&out, FormatText, report, opts); err != nil {
			t.Fatal(err)
		}
		// The line is long enough to wrap; read it with its wrapping undone.
		if !strings.Contains(strings.Join(strings.Fields(out.String()), " "), want) {
			t.Errorf("%s: the report lacks %q", name, want)
		}
	}
	if !strings.Contains(plain, "Unfinished: the scan was stopped before it was done with this address") {
		t.Error("the report does not say which address the scan was not done with")
	}
}

// TestTheAnswerWaitStatesTheRuleOfEachTransportTried checks the account of
// the wait a report gives after its figures: the rule of the TCP tries when
// the scan tried TCP ports, the rule of the UDP tries when it tried UDP
// ports, and the promise that holds for both, always.
func TestTheAnswerWaitStatesTheRuleOfEachTransportTried(t *testing.T) {
	w := AnswerWait{SmoothedMS: 2, VarianceMS: 1, TimeoutMS: 100, Samples: 3}
	for _, c := range []struct {
		name     string
		tcp, udp bool
	}{{"TCP alone", true, false}, {"UDP alone", false, true}, {"both", true, true}} {
		got := answerWaitText(w, c.tcp, c.udp)
		if !strings.HasPrefix(got, "100 ms for a shortened try (smoothed round trip 2 ms, variance 1 ms, from 3 answers). ") {
			t.Errorf("%s: the figures read %q", c.name, got)
		}
		if strings.Contains(got, answerWaitTCPRule) != c.tcp || strings.Contains(got, answerWaitUDPRule) != c.udp {
			t.Errorf("%s: the rules stated do not match the transports tried: %q", c.name, got)
		}
		if !strings.HasSuffix(got, " "+answerWaitPromise) {
			t.Errorf("%s: the promise is missing: %q", c.name, got)
		}
	}
	for name, rule := range map[string]string{"TCP": answerWaitTCPRule, "UDP": answerWaitUDPRule, "promise": answerWaitPromise} {
		if !strings.Contains(rule, "whole timeout") {
			t.Errorf("the %s sentence does not say which tries wait the whole timeout: %q", name, rule)
		}
	}
	if !strings.Contains(answerWaitUDPRule, "--initial-rtt-timeout") || !strings.Contains(answerWaitUDPRule, "--min-rtt-timeout") {
		t.Error("the UDP sentence does not say how the wait of a UDP port is made to adapt")
	}
}

// TestTheStylesheetStatesTheAnswerWaitRuleAsTheReportDoes holds the page
// the XML stylesheet makes to the readable report's account of the wait:
// the same sentences, so the two can never describe different rules.
func TestTheStylesheetStatesTheAnswerWaitRuleAsTheReportDoes(t *testing.T) {
	sheet, err := os.ReadFile("../../docs/raadmap.xsl")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(sheet)), " ")
	for _, sentence := range []string{" ms for a shortened try (smoothed round trip ", answerWaitTCPRule, answerWaitUDPRule, answerWaitPromise} {
		if !strings.Contains(text, sentence) {
			t.Errorf("docs/raadmap.xsl does not say, as the report does: %q", sentence)
		}
	}
}

func TestAReportAddedToAFileStartsWithABlankLine(t *testing.T) {
	report := smallReport()
	var first, second bytes.Buffer
	if err := WriteReportWith(&first, FormatText, report, TextOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := WriteReportWith(&second, FormatText, report, TextOptions{FollowsEarlier: true}); err != nil {
		t.Fatal(err)
	}
	if second.String() != "\n"+first.String() {
		t.Errorf("a report that follows an earlier one begins %q", second.String()[:20])
	}
}

func TestTheXMLTimesCarryTheAdaptiveWait(t *testing.T) {
	type times struct {
		SRTT   int64 `xml:"srtt,attr"`
		RTTVar int64 `xml:"rttvar,attr"`
		To     int64 `xml:"to,attr"`
	}
	var run struct {
		Hosts []struct {
			Address struct {
				Addr string `xml:"addr,attr"`
			} `xml:"address"`
			Times *times `xml:"times"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal(render(t, FormatXML, fullReport()), &run); err != nil {
		t.Fatal(err)
	}
	seen := map[string]times{}
	for _, h := range run.Hosts {
		if h.Times != nil {
			seen[h.Address.Addr] = *h.Times
		}
	}
	// A fixed wait: the median latency, and nothing adapted.
	if got := seen["127.0.0.1"]; got != (times{SRTT: 420}) {
		t.Errorf("the address with a fixed wait: %+v", got)
	}
	// An adaptive wait: the three figures of the timer, in microseconds.
	if got := seen["::1"]; got != (times{SRTT: 118250, RTTVar: 9500, To: 156250}) {
		t.Errorf("the address with an adaptive wait: %+v", got)
	}
}
