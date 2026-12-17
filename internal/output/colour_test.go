package output

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/colour"
)

// The tests in this file hold the colours of the readable report to three
// rules. Colour changes no word: the report with its colours taken out is
// the report written without them, character for character. Each area has
// the colour the documentation gives it. And nothing a scanned service
// sent can add an escape sequence: those in a report are the palette's own.

// escapeCharacter begins every escape sequence a terminal acts on.
const escapeCharacter = "\x1b"

// colouredTextOf renders a report as text for a terminal that shows
// colour, with the options given.
func colouredTextOf(t *testing.T, r Report, o TextOptions) string {
	t.Helper()
	o.Colour = colour.On()
	var buf bytes.Buffer
	if err := WriteText(&buf, r, o); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// plainTextOf renders a report as text with no colour, with the options
// given and at the width they name.
func plainTextOf(t *testing.T, r Report, o TextOptions) string {
	t.Helper()
	o.Colour = colour.Off()
	var buf bytes.Buffer
	if err := WriteText(&buf, r, o); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// colourOptionSets are the ways the report is asked for in these tests:
// every level of detail, with and without reasons, at the default width and
// at widths narrow enough to wrap every kind of line.
var colourOptionSets = append([]TextOptions{
	{},
	{Width: 30},
	{Width: 60, Reasons: true},
	{Detail: DetailFull, Width: 140},
}, textOptionSets...)

func TestColourChangesNoWordOfTheReport(t *testing.T) {
	for name, build := range goldenReports {
		for _, options := range colourOptionSets {
			plain, coloured := plainTextOf(t, build(), options), colouredTextOf(t, build(), options)
			if !strings.Contains(coloured, escapeCharacter) {
				t.Errorf("%s, %+v: the coloured report holds no colour", name, options)
			}
			if got := colour.Strip(coloured); got != plain {
				t.Errorf("%s, %+v: the report with its colours taken out is not the plain report:\n%s", name, options, whereTheyDiffer(got, plain))
			}
			if strings.Contains(plain, escapeCharacter) {
				t.Errorf("%s, %+v: the plain report holds an escape sequence", name, options)
			}
		}
	}
}

// whereTheyDiffer shows the first line at which two texts differ.
func whereTheyDiffer(got, want string) string {
	gotLines, wantLines := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := range min(len(gotLines), len(wantLines)) {
		if gotLines[i] != wantLines[i] {
			return "got  " + gotLines[i] + "\nwant " + wantLines[i]
		}
	}
	return "one text is the start of the other"
}

// The sequences of the palette, written out for the test: what a terminal
// is sent for each area.
const (
	boldOn      = "\x1b[1m"
	hostOn      = "\x1b[1;36m"
	greenOn     = "\x1b[32m"
	redOn       = "\x1b[31m"
	yellowOn    = "\x1b[33m"
	blueOn      = "\x1b[34m"
	criticalOn  = "\x1b[1;35m"
	exploitedOn = "\x1b[1;7;31m"
	coloursOff  = "\x1b[0m"
)

func TestEachAreaOfTheReportHasItsColour(t *testing.T) {
	text := colouredTextOf(t, fullReport(), TextOptions{Width: wordingWidth})
	wantLines(t, text,
		// The heading, and the line that opens a host with the host in cyan.
		boldOn+"RaadMap 0.1.0-dev scan report"+coloursOff+"\n",
		boldOn+"Scan report for "+coloursOff+hostOn+"localhost (127.0.0.1)"+coloursOff+"\n",
		// Labels and section names.
		blueOn+"Started:"+coloursOff+" ",
		blueOn+"Command:"+coloursOff+" raadmap",
		blueOn+"Not shown:"+coloursOff+" 990 closed",
		blueOn+"PORT      STATE     SERVICE   VERSION"+coloursOff+"\n",
		"    "+blueOn+"Identifiers:"+coloursOff+"        cpe:2.3:a:openbsd:openssh",
		"    "+blueOn+"SSH"+coloursOff+"\n",
		"      "+blueOn+"Key exchange:"+coloursOff+"     sntrup761x25519",
		"    "+blueOn+"HTTP"+coloursOff+"\n",
		"    "+blueOn+"TLS"+coloursOff+"\n",
		"    "+blueOn+"Not identified"+coloursOff+"\n",
		"    "+blueOn+"Vulnerabilities (6 matched: 4 may apply to this service; 2 client-side or needing a module)"+coloursOff+"\n",
		"      "+blueOn+"Client-side:"+coloursOff+" the published description",
		"          "+blueOn+"Condition:"+coloursOff+" applies only to the edition",
		blueOn+"Operating system:"+coloursOff+" ",
		// The states, the service in bold and the version plain.
		"22/tcp    "+greenOn+"open"+coloursOff+"      "+boldOn+"ssh"+coloursOff+"       OpenSSH 9.6p1 Debian 4 (protocol 2.0; Linux)\n",
		"23/tcp    "+redOn+"closed"+coloursOff+"    telnet?\n",
		"25/tcp    "+yellowOn+"filtered"+coloursOff+"  smtp?\n",
		"443/tcp   "+greenOn+"open"+coloursOff+"      "+boldOn+"tls/http"+coloursOff+"  Grafana 11.4.0\n",
		// A service that was not identified, guessed from the port's number
		// or not named at all, is not in bold.
		"111/tcp   "+yellowOn+"filtered"+coloursOff+"  unknown\n",
		// Vulnerabilities by severity, and the mark of one known to be
		// exploited.
		"      "+criticalOn+"CVE-2099-0001"+coloursOff+"  "+criticalOn+"critical"+coloursOff+"  9.8  "+exploitedOn+"KNOWN EXPLOITED"+coloursOff+"  likelihood 94.2%",
		"      "+redOn+"CVE-2099-0006"+coloursOff+"  "+redOn+"high"+coloursOff+"      8.1  "+exploitedOn+"KNOWN EXPLOITED"+coloursOff,
		"      "+yellowOn+"CVE-2099-0002"+coloursOff+"  "+yellowOn+"medium"+coloursOff+"    5.9  likelihood 1.2%",
		// Notes, and the closing summary in bold.
		yellowOn+"Note:"+coloursOff+" ",
		boldOn+"RaadMap done: 3 addresses scanned (2 up), 1000 ports each: 8 open, 1990 closed, 1002 filtered."+coloursOff+"\n",
		boldOn+"Services: 8 open ports listed;",
		boldOn+"Vulnerabilities: 8 matched",
		blueOn+"Finished:"+coloursOff+" ",
	)
}

func TestTheStatesOfAUDPScanHaveTheirColours(t *testing.T) {
	text := colouredTextOf(t, udpReport(), TextOptions{Width: wordingWidth})
	wantLines(t, text,
		"161/udp  "+yellowOn+"open|filtered"+coloursOff,
		"69/udp   "+redOn+"closed"+coloursOff,
		"500/udp  "+yellowOn+"filtered"+coloursOff,
		"53/udp   "+greenOn+"open"+coloursOff,
	)
}

func TestTheTableOfDevicesHasItsColours(t *testing.T) {
	text := colouredTextOf(t, devicesReport(), TextOptions{Width: wordingWidth})
	wantLines(t, text,
		blueOn+devicesTitle+coloursOff+"\n",
		blueOn+"ADDRESS ",
		"\n"+hostOn+"192.0.2.1"+coloursOff+"  ",
		blueOn+"Hardware address:"+coloursOff+" ",
	)
}

func TestALowSeverityIsBlueAndAnUnknownOneIsPlain(t *testing.T) {
	rec := Record{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Vulnerabilities: []Vulnerability{
			{ID: "CVE-2099-7001", Severity: "low", Score: 2.1, Match: MatchVersion},
			{ID: "CVE-2099-7002", Score: 1.0, Match: MatchVersion},
			{ID: "CVE-2099-7003", Severity: "LOW", Score: 0.5, Match: MatchVersion},
		}}
	text := colouredTextOf(t, Report{Records: []Record{rec}}, TextOptions{Width: wordingWidth})
	wantLines(t, text,
		"      "+blueOn+"CVE-2099-7001"+coloursOff+"  "+blueOn+"low"+coloursOff+"  2.1  version match",
		"      CVE-2099-7002  -    1.0  version match",
		"      "+blueOn+"CVE-2099-7003"+coloursOff+"  "+blueOn+"LOW"+coloursOff+"  0.5  version match",
	)
}

// TestNoSentenceIsPaintedYellow holds the rule that a pale colour goes on
// a label and never on a sentence: after the label of a note the terminal
// is back in its own colours before the note's first word.
func TestNoSentenceIsPaintedYellow(t *testing.T) {
	report := fullReport()
	report.AddNotef("%s", "An invented note, long enough to be a sentence that a reader must be able to read.")
	text := colouredTextOf(t, report, TextOptions{})
	for _, line := range strings.Split(text, "\n") {
		if at := strings.Index(line, yellowOn); at >= 0 {
			painted, _, _ := strings.Cut(line[at+len(yellowOn):], coloursOff)
			if strings.Contains(painted, " ") {
				t.Errorf("a phrase of several words is painted yellow: %q", painted)
			}
		}
	}
	wantLines(t, text, yellowOn+"Note:"+coloursOff+" An invented note")
}

// paletteLookalikes is text a service might send to add colour of its own
// to a report, or to end RaadMap's: the very sequences the palette writes,
// two that only a terminal with more colours knows, and the hostile text of
// every other test.
const paletteLookalikes = "\x1b[31m\x1b[1;7;31mKNOWN EXPLOITED\x1b[0m\x1b[0m \x1b[38;5;196m\x1b[48;2;1;2;3m " + hostile

// TestAHostileBannerCannotAddAnEscapeSequence writes, with colour on, a
// report in which every text is a service's attempt at escape sequences,
// the palette's own among them. The only escape sequences in what is
// written are the palette's, added by the writer: taking them out leaves
// the plain report, which holds no escape character at all and shows each
// sequence the service sent written out as text.
func TestAHostileBannerCannotAddAnEscapeSequence(t *testing.T) {
	everything := fullReport()
	poison(reflect.ValueOf(&everything).Elem(), paletteLookalikes, nil)
	steered := fullReport()
	poison(reflect.ValueOf(&steered).Elem(), paletteLookalikes, layoutFields)
	for name, r := range map[string]Report{"everything": everything, "steered": steered} {
		for _, options := range colourOptionSets {
			plain, coloured := plainTextOf(t, r, options), colouredTextOf(t, r, options)
			assertPrintable(t, []byte(plain), "\n")
			if !strings.Contains(plain, `\x1b[31m\x1b[1;7;31mKNOWN EXPLOITED\x1b[0m`) {
				t.Fatalf("%s: the plain report does not show the service's sequences written out", name)
			}
			stripped := colour.Strip(coloured)
			if stripped != plain {
				t.Errorf("%s, %+v: with the palette's sequences taken out the report is not the plain one:\n%s", name, options, whereTheyDiffer(stripped, plain))
			}
			if strings.Contains(stripped, escapeCharacter) {
				t.Errorf("%s, %+v: an escape sequence that is not the palette's reached the report", name, options)
			}
			assertBalanced(t, name, coloured)
		}
	}
}

// assertBalanced fails unless every sequence that begins a colour is ended
// by the reset on the same line before another begins: the shape of what
// the writer paints, which a sequence slipped in from outside would break.
func assertBalanced(t *testing.T, what, coloured string) {
	t.Helper()
	for _, line := range strings.Split(coloured, "\n") {
		painting := false
		for rest := line; ; {
			at := strings.Index(rest, escapeCharacter)
			if at < 0 {
				break
			}
			rest = rest[at:]
			ends := strings.HasPrefix(rest, coloursOff)
			if ends != painting {
				t.Errorf("%s: the colours of a line do not open and close in turn: %q", what, line)
				break
			}
			painting = !painting
			rest = rest[len(escapeCharacter):]
		}
		if painting {
			t.Errorf("%s: a line ends with a colour still on: %q", what, line)
		}
	}
}

// TestThePrinterPaintsOnlyWhatItHasMadeSafe gives each way the printer
// writes a line pieces that hold escape sequences, and counts the escape
// characters that come out: two for each piece it paints, the sequence
// that begins the style and the reset, and none from the text.
func TestThePrinterPaintsOnlyWhatItHasMadeSafe(t *testing.T) {
	const evil = "\x1b[31mevil\x1b[0m"
	for what, c := range map[string]struct {
		write   func(p *printer)
		painted int
	}{
		"line":       {func(p *printer) { p.line(0, evil) }, 0},
		"styledLine": {func(p *printer) { p.styledLine(0, colour.Heading, evil) }, 1},
		"parts":      {func(p *printer) { p.parts(0, styled(colour.Host, evil), plain(evil), styled(colour.Open, evil)) }, 2},
		"leading":    {func(p *printer) { p.leading(0, evil+" "+evil, styled(colour.Label, evil)) }, 1},
		"field":      {func(p *printer) { p.field(4, evil, evil) }, 1},
		"labelled":   {func(p *printer) { p.labelled(0, evil+": ", evil) }, 1},
		"hanging":    {func(p *printer) { p.hanging(0, evil+": ", evil) }, 0},
		"paragraph":  {func(p *printer) { p.paragraphIn(0, colour.Summary, evil) }, 1},
		"opened":     {func(p *printer) { p.opened(0, colour.Note, evil, evil+" "+evil) }, 1},
		"row": {func(p *printer) {
			p.row(6, styled(colour.Critical, evil), plain(columnGap), styled(colour.Exploited, evil))
		}, 2},
		"tableRow": {func(p *printer) {
			p.tableRow([]string{evil, evil, evil}, []colour.Style{colour.Plain, colour.Open, colour.Service}, []int{40, 40})
		}, 2},
	} {
		var buf bytes.Buffer
		p := newPrinter(&buf, 200, colour.On())
		c.write(p)
		if err := p.flush(); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(buf.String(), escapeCharacter); got != 2*c.painted {
			t.Errorf("%s: %d escape characters were written, want %d: %q", what, got, 2*c.painted, buf.String())
		}
		if got := strings.Count(buf.String(), `\x1b[31mevil\x1b[0m`); got == 0 {
			t.Errorf("%s: the text is not shown with its escape characters written out: %q", what, buf.String())
		}
	}
}

// TestALineCutInsideAPaintedPieceKeepsItsColour checks the line that was
// wrapped after its pieces were set: what is left of a piece is painted,
// and a line that begins another way is written plain.
func TestALineCutInsideAPaintedPieceKeepsItsColour(t *testing.T) {
	for want, write := range map[string]func(p *printer){
		blueOn + "Label:" + coloursOff + " value\n": func(p *printer) { p.leading(0, "Label: value", styled(colour.Label, "Label:")) },
		blueOn + "Lab" + coloursOff + "\n":          func(p *printer) { p.leading(0, "Lab", styled(colour.Label, "Label:"), styled(colour.Open, "open")) },
		"Another line\n":                            func(p *printer) { p.leading(0, "Another line", styled(colour.Label, "Label:")) },
		greenOn + "open" + coloursOff + "\n": func(p *printer) {
			p.leading(0, "open", styled(colour.Open, "open"), plain("    "), styled(colour.Service, ""))
		},
		"a  " + greenOn + "b" + coloursOff + "  c\n": func(p *printer) { p.leading(0, "a  b  c", plain("a  "), styled(colour.Open, "b")) },
	} {
		var buf bytes.Buffer
		p := newPrinter(&buf, 80, colour.On())
		write(p)
		if err := p.flush(); err != nil {
			t.Fatal(err)
		}
		if buf.String() != want {
			t.Errorf("wrote %q, want %q", buf.String(), want)
		}
	}
}

// TestALongVulnerabilityRowIsPaintedOnItsFirstLine checks a row too wide
// for the report: its first line carries the colours, and the columns that
// continue under it are plain.
func TestALongVulnerabilityRowIsPaintedOnItsFirstLine(t *testing.T) {
	rec := Record{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen, Service: "http",
		Vulnerabilities: []Vulnerability{{ID: "CVE-2099-9001", Severity: "critical", Score: 9.1, KnownExploited: true,
			Likelihood: 0.999, Match: MatchVersion, Product: "Example Server"}}}
	text := colouredTextOf(t, Report{Records: []Record{rec}}, TextOptions{Width: 60})
	wantLines(t, text,
		"      "+criticalOn+"CVE-2099-9001"+coloursOff+"  "+criticalOn+"critical"+coloursOff+"  9.1  "+exploitedOn+"KNOWN EXPLOITED"+coloursOff+"\n"+
			"          likelihood 99.9%  version match, not confirmed\n")
}

// TestAVersionContinuedUnderItsColumnKeepsTheRowsColours checks the row of
// a port whose version wraps: the state and the service are painted on its
// first line as in any other row.
func TestAVersionContinuedUnderItsColumnKeepsTheRowsColours(t *testing.T) {
	r := Report{Records: []Record{{Host: "127.0.0.1", IP: "127.0.0.1", Port: 25, Protocol: ProtocolTCP, State: StateOpen, Service: "smtp",
		Product: "Postfix", Info: "host name mail.lab.test; message size limit 10240000 bytes; VRFY offered"}}}
	text := colouredTextOf(t, r, TextOptions{Width: 60, Detail: DetailBrief})
	wantLines(t, text,
		"25/tcp  "+greenOn+"open"+coloursOff+"   "+boldOn+"smtp"+coloursOff+"     Postfix (host name mail.lab.test;\n"+
			"                        message size limit 10240000 bytes;\n")
}

// TestTheOtherFormatsAreNeverColoured checks that the palette of the
// readable report reaches no other format: each is written for a program
// or a browser, which would read an escape sequence as data.
func TestTheOtherFormatsAreNeverColoured(t *testing.T) {
	for _, format := range Formats() {
		if format == FormatText {
			continue
		}
		var buf bytes.Buffer
		if err := WriteReportWith(&buf, format, fullReport(), TextOptions{Colour: colour.On()}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), escapeCharacter) {
			t.Errorf("the %s output holds an escape sequence", format)
		}
	}
}
