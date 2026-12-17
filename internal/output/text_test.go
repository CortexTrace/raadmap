package output

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// wordingWidth is the width the tests of wording read the report at when
// they ask for none. They hold what a line says, and at this width the
// lines they quote are whole. Where the report breaks a line at its own
// width is held by the golden files and by the tests that name a width.
const wordingWidth = 100

// textOf renders a report as text with the given options, at wordingWidth
// when the options name no width.
func textOf(t *testing.T, r Report, o TextOptions) string {
	t.Helper()
	if o.Width == 0 {
		o.Width = wordingWidth
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, r, o); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// wantLines fails for each line of want that the text lacks.
func wantLines(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, line := range want {
		if !strings.Contains(text, line) {
			t.Errorf("the report lacks %q", line)
		}
	}
}

func TestTextReportSaysWhatTheTaskAsksFor(t *testing.T) {
	text := textOf(t, fullReport(), TextOptions{})
	wantLines(t, text,
		"Scan report for localhost (127.0.0.1)",
		"Host is up (0.42 ms median latency).",
		"Reverse names: localhost, loopback.test",
		"Not shown: 990 closed tcp ports (refused)",
		"PORT      STATE     SERVICE   VERSION",
		"22/tcp    open      ssh       OpenSSH 9.6p1 Debian 4 (protocol 2.0; Linux)",
		"443/tcp   open      tls/http  Grafana 11.4.0",
		"5000/tcp  open      upnp?",
		"Post-quantum:     sntrup761x25519-sha512@openssh.com, mlkem768x25519-sha256",
		"Key exchange:     X25519MLKEM768 (post-quantum)",
		"Key exchange:     X25519 (not post-quantum)",
		"Valid:            2026-10-25 to 2028-10-24 (expires in 679 days)",
		"Valid:            2024-01-01 to 2025-01-01 (EXPIRED 713 days ago)",
		"Issuer:           CN=old.test (self-signed)",
		"Front server:       nginx 1.27.5, in front of the application named above",
		"Identifiers:        cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*",
		"CVE-2099-0001  critical  9.8  KNOWN EXPLOITED  likelihood 94.2%  version match, not confirmed",
		"CVE-2099-0003  high  7.5  likelihood 31.0%  confirmed by a test",
		"A version match is a lead to check, not a finding",
		`Registered for: "upnp", a guess from port 5000, not an identification.`,
		"docs/DATABASE.md",
		"Note: Identification stopped when the time allowed for one port ran out (-port-budget)",
		"Operating system: Debian, Linux (as the host's services state it; not measured)",
		"Host did not answer: none of the 1000 ports tried accepted or refused a connection.",
		"RaadMap done: 3 addresses scanned (2 up), 1000 ports each: 8 open, 1990 closed, 1002 filtered.",
		"Elapsed: 12.34s",
	)
}

func TestTextReportSortsPortsAndUrgentVulnerabilitiesFirst(t *testing.T) {
	text := textOf(t, fullReport(), TextOptions{})
	order := []string{"22/tcp", "23/tcp", "25/tcp", "80/tcp", "111/tcp", "443/tcp", "3000/tcp", "5000/tcp", "8443/tcp",
		"Scan report for ip6-localhost (::1)", "Scan report for 127.0.0.2"}
	last := -1
	for _, mark := range order {
		at := strings.Index(text, "\n"+mark)
		if at <= last {
			t.Errorf("%q is out of order", mark)
		}
		last = at
	}
	if strings.Index(text, "CVE-2099-0001") > strings.Index(text, "CVE-2099-0002") {
		t.Error("the vulnerability known to be exploited should be listed first")
	}
}

func TestTextDetailLevels(t *testing.T) {
	brief := textOf(t, fullReport(), TextOptions{Detail: DetailBrief})
	for _, section := range []string{"\n    SSH\n", "\n    HTTP\n", "\n    TLS\n", "Vulnerabilities (", "Not identified", "Front server", "Reason:"} {
		if strings.Contains(brief, section) {
			t.Errorf("the brief report prints detail under a port: %q", section)
		}
	}
	wantLines(t, brief, "22/tcp    open      ssh       OpenSSH 9.6p1 Debian 4 (protocol 2.0; Linux)", "Not shown: 990 closed")

	standard := textOf(t, fullReport(), TextOptions{})
	full := textOf(t, fullReport(), TextOptions{Detail: DetailFull})
	for _, only := range []string{"Fingerprint:        openssh-banner", "Reason:             connected",
		"Evidence (the service's own words, untrusted)", `SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n`,
		"grafana-api-health; front server nginx-server-header"} {
		if strings.Contains(standard, only) {
			t.Errorf("the standard report shows %q, which belongs to the full report", only)
		}
		if !strings.Contains(full, only) {
			t.Errorf("the full report lacks %q", only)
		}
	}
	// The standard report gives a reason only where it says more than the
	// state does: closed means refused and filtered means no answer.
	wantLines(t, standard, "Reason:             unreachable")
	for _, implied := range []string{"Reason:             refused", "Reason:             no-answer"} {
		if strings.Contains(standard, implied) {
			t.Errorf("the standard report prints %q, which the state already says", implied)
		}
		if !strings.Contains(full, implied) {
			t.Errorf("the full report lacks %q", implied)
		}
	}
}

func TestTextCutsLongListsAndSaysSo(t *testing.T) {
	r := fullReport()
	ssh := &r.Records[1]
	for i := range 60 {
		ssh.SSH.Ciphers = append(ssh.SSH.Ciphers, "cipher-"+string(rune('a'+i%26)))
		ssh.Vulnerabilities = append(ssh.Vulnerabilities, Vulnerability{ID: "CVE-2099-1" + strings.Repeat("0", i%3), Match: MatchVersion})
	}
	ssh.VulnerabilitiesMatched, ssh.VulnerabilitiesScoped = 0, 0
	standard := textOf(t, r, TextOptions{})
	wantWrapped(t, standard, "and 23 more", "Vulnerabilities (64 matched: 63 may apply to this service; 1 client-side or needing a module)",
		"and 54 more; none of them is known to be exploited. The JSON lines, XML and HTML reports list every one.")
	if !strings.Contains(standard, "CVE-2099-0004") {
		t.Error("the cut must keep the highest-scored entry, whatever its scope")
	}
	for _, exploited := range []string{"CVE-2099-0001", "CVE-2099-0006"} {
		if !strings.Contains(standard, exploited) {
			t.Errorf("the cut must never leave out %s, which is known to be exploited", exploited)
		}
	}
	full := textOf(t, r, TextOptions{Detail: DetailFull})
	if strings.Contains(full, " more") {
		t.Error("the full report cut a list")
	}
	if got := strings.Count(textOf(t, r, TextOptions{MaxVulnerabilities: 3}), "CVE-2099-"); got != 6 {
		t.Errorf("a limit of 3 vulnerabilities listed %d lines naming one, want 6 "+
			"(3 on port 22, 2 on port 443 and the record ruled out there, which no limit removes)", got)
	}
	if strings.Contains(textOf(t, r, TextOptions{MaxVulnerabilities: -1}), "more; the JSON lines") {
		t.Error("a negative limit should list every vulnerability")
	}
}

func TestTextWrapsAtTheWidthAsked(t *testing.T) {
	for _, width := range []int{60, 80, 100, 140} {
		inDevices := false
		for _, line := range strings.Split(textOf(t, fullReport(), TextOptions{Width: width}), "\n") {
			// The rows of the table of devices are never broken, from its
			// title to the blank line after it, and neither are the
			// headings of a table of ports. A port's row is: its version
			// continues under the VERSION column.
			switch {
			case line == devicesTitle:
				inDevices = true
			case line == "":
				inDevices = false
			}
			// A single word longer than the room left (an identifier, an
			// algorithm name) is never broken, so allow for the longest.
			if over := utf8.RuneCountInString(line) - width; over > 0 && strings.Count(strings.TrimSpace(line), " ") > 1 &&
				!strings.HasPrefix(line, "PORT") && !inDevices {
				words := strings.Fields(line)
				if last := words[len(words)-1]; utf8.RuneCountInString(last) < over {
					t.Errorf("width %d: line of %d characters: %q", width, utf8.RuneCountInString(line), line)
				}
			}
		}
	}
}

// TestALongVersionContinuesUnderItsColumn checks the row of a port whose
// version is wider than the report: the version is wrapped, each further
// line starts under the VERSION column, and the columns before it are as
// they are in every other row.
func TestALongVersionContinuesUnderItsColumn(t *testing.T) {
	r := Report{Records: []Record{
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 22, Protocol: ProtocolTCP, State: StateOpen, Service: "ssh", Product: "OpenSSH"},
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 25, Protocol: ProtocolTCP, State: StateOpen, Service: "smtp",
			Product: "Postfix", Info: "host name mail.lab.test; message size limit 10240000 bytes; VRFY offered"},
	}}
	text := textOf(t, r, TextOptions{Width: 60, Detail: DetailBrief})
	wantLines(t, text,
		"PORT    STATE  SERVICE  VERSION\n"+
			"22/tcp  open   ssh      OpenSSH\n"+
			"25/tcp  open   smtp     Postfix (host name mail.lab.test;\n"+
			"                        message size limit 10240000 bytes;\n"+
			"                        VRFY offered)\n")
	for _, line := range strings.Split(text, "\n") {
		if utf8.RuneCountInString(line) > 60 {
			t.Errorf("a line of %d characters in a report 60 wide: %q", utf8.RuneCountInString(line), line)
		}
	}
}

func TestTextReportFromRecordsAlone(t *testing.T) {
	// A report as the scanner builds it before hosts are filled in: records
	// and totals only.
	r := Report{
		Records: []Record{
			{Host: "localhost", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen, Service: "http", Product: "nginx"},
			{Host: "localhost", IP: "127.0.0.1", Port: 22, Protocol: ProtocolTCP, State: StateOpen, Service: ServiceUnknown},
		},
		Stats: Stats{Hosts: 1, Ports: 100, Open: 2, Closed: 98, Elapsed: 1500 * time.Millisecond},
	}
	text := textOf(t, r, TextOptions{})
	wantLines(t, text,
		"RaadMap scan report",
		"Scan report for localhost (127.0.0.1)",
		"Host is up.",
		"Not shown: 98 closed tcp ports (refused)",
		"22/tcp  open   unknown",
		"80/tcp  open   http     nginx",
		"It sent nothing RaadMap could quote in answer to its probes.",
		"RaadMap done: 1 address scanned (1 up), 100 ports each: 2 open, 98 closed, 0 filtered.",
		"Services: 2 open ports listed; 1 identified, 0 of them with a version; 1 not identified.",
		"Elapsed: 1.5s",
	)
	if strings.Contains(text, "Started:") || strings.Contains(text, "Finished:") || strings.Contains(text, "Command:") {
		t.Error("the report printed a time or a command it was not given")
	}
}

func TestTextHostWithNothingOpen(t *testing.T) {
	r := Report{Stats: Stats{Hosts: 2, Ports: 100, Closed: 101, Filtered: 99, HostDetails: []Host{
		{IP: "127.0.0.1", Up: true, Closed: 100},
		{IP: "127.0.0.2", Up: true, Closed: 1, Filtered: 99},
	}}}
	wantLines(t, textOf(t, r, TextOptions{}),
		"All 100 scanned tcp ports are closed (refused).",
		"Not shown: 1 closed tcp port (refused), 99 filtered tcp ports (no-answer or unreachable)",
	)
}

func TestWrapQuotedKeepsEscapesWhole(t *testing.T) {
	quoted := Quote([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n\x00\x01\x02\x03binary\xff\xfe\xfd tail"))
	for width := 1; width < 40; width++ {
		rows := wrapQuoted(quoted, width)
		if strings.Join(rows, "") != quoted {
			t.Fatalf("width %d: the rows do not join back to the answer", width)
		}
		for _, row := range rows {
			if _, err := Unquote(row); err != nil {
				t.Errorf("width %d: row %q splits an escape: %v", width, row, err)
			}
			if utf8.RuneCountInString(row) > max(width, hexEscapeLength) {
				t.Errorf("width %d: row %q is too long", width, row)
			}
		}
	}
	if rows := wrapQuoted(`a\r\nb\r\n`, 80); len(rows) != 2 || rows[0] != `a\r\n` {
		t.Errorf("an answer should break after each line feed: %q", rows)
	}
}

func TestWriteReportRefusesAnUnknownFormat(t *testing.T) {
	err := WriteReport(new(bytes.Buffer), "pdf", Report{})
	if err == nil || !strings.Contains(err.Error(), `"pdf" is not available`) || !strings.Contains(err.Error(), "text, jsonl, xml, grep, html") {
		t.Errorf("error = %v", err)
	}
}

// failingWriter refuses every write, to show an error reaches the caller.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errWrite }

// errWrite is the error failingWriter returns.
var errWrite = &writeError{}

// writeError is a distinct error type for failingWriter.
type writeError struct{}

func (*writeError) Error() string { return "write refused" }

func TestEveryFormatReportsAWriteError(t *testing.T) {
	for _, format := range Formats() {
		if err := WriteReport(failingWriter{}, format, fullReport()); err == nil {
			t.Errorf("%s: a failed write went unreported", format)
		}
	}
}

// TestTotalsDoNotClaimWhatIsUnknown covers a report built without a Host per
// address: three addresses were scanned but only one has a record, so nothing
// says whether the other two answered and no format may call them down.
func TestTotalsDoNotClaimWhatIsUnknown(t *testing.T) {
	r := Report{
		Records: []Record{{Host: "127.0.0.1", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen, Service: "http"}},
		Stats:   Stats{Hosts: 3, Ports: 10, Open: 1, Closed: 29},
	}
	wantLines(t, textOf(t, r, TextOptions{}), "RaadMap done: 3 addresses scanned (1 listed, 1 up), 10 ports each: 1 open, 29 closed, 0 filtered.")
	wantLines(t, string(render(t, FormatGrep, r)), "-- 3 addresses (1 listed, 1 up) scanned in")
	xml := string(render(t, FormatXML, r))
	wantLines(t, xml, `<hosts up="1" down="0" total="1">`, `<raad:totals hosts="3" ports="10" open="1" closed="29" filtered="0">`)
}

// TestVersionColumnDoesNotRepeatTheComment covers an SSH record as the scanner
// builds it: Info carries the server's comment ("Debian-4") beside the
// protocol, and the distribution read from that comment is already printed.
func TestVersionColumnDoesNotRepeatTheComment(t *testing.T) {
	rec := fixtureSSH()
	if got, want := versionText(rec), "OpenSSH 9.6p1 Debian 4 (protocol 2.0; Linux)"; got != want {
		t.Errorf("version column = %q, want %q", got, want)
	}
	rec.SSH.Distribution, rec.SSH.PackageRevision = "", ""
	if got, want := versionText(rec), "OpenSSH 9.6p1 (Debian-4; protocol 2.0; Linux)"; got != want {
		t.Errorf("with no distribution read from it the comment must stay: %q, want %q", got, want)
	}
	rec.SSH = nil
	if got, want := versionText(rec), "OpenSSH 9.6p1 (Debian-4; protocol 2.0; Linux)"; got != want {
		t.Errorf("without SSH detail Info is printed whole: %q, want %q", got, want)
	}
}

// TestVersionColumnKeepsAllOfAnSSHComment covers a comment that holds more
// than the distribution build read from it. The build is printed beside the
// version, and the comment stays whole in the brackets: the words after the
// build are in no other part of the column. The line form and the XML
// document carry the same text.
func TestVersionColumnKeepsAllOfAnSSHComment(t *testing.T) {
	const comment = "Debian-4 hardened build"
	rec := fixtureSSH()
	rec.SSH.Comment, rec.Info = comment, comment+"; protocol 2.0"
	if got, want := versionText(rec), "OpenSSH 9.6p1 Debian 4 (Debian-4 hardened build; protocol 2.0; Linux)"; got != want {
		t.Errorf("version column = %q, want %q", got, want)
	}
	r := Report{Records: []Record{rec}, Stats: Stats{Hosts: 1, Ports: 1, Open: 1}}
	for format, written := range map[string]string{
		"readable report": textOf(t, r, TextOptions{}),
		"line form":       string(render(t, FormatGrep, r)),
		"XML document":    string(render(t, FormatXML, r)),
	} {
		if !strings.Contains(written, "hardened build") {
			t.Errorf("the %s lost the words of the comment after the build:\n%s", format, written)
		}
	}

	// A revision with nothing after it is all the comment says, with or
	// without space around it, and is not repeated.
	rec.SSH.Comment, rec.Info = " Debian-4 ", "Debian-4; protocol 2.0"
	if got, want := versionText(rec), "OpenSSH 9.6p1 Debian 4 (protocol 2.0; Linux)"; got != want {
		t.Errorf("version column = %q, want %q", got, want)
	}
}
