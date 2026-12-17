package output

import (
	"bytes"
	"strings"
	"testing"
)

// halfOpenReport is a report of a half-open scan of one address: one open
// port listed, with two closed ports and one filtered port that have no
// record of their own.
func halfOpenReport() Report {
	return Report{
		Version: "0.0.0", Args: []string{"raadmap", "-sS", "192.0.2.1"}, Scan: ScanSYN,
		Started: fixtureStarted, Finished: fixtureFinished,
		Records: []Record{{Host: "192.0.2.1", IP: "192.0.2.1", Port: 22, Protocol: ProtocolTCP,
			State: StateOpen, Service: "ssh", Reason: ReasonSynAck}},
		ScannedPorts: []int{22, 23, 24, 25},
		Stats: Stats{Hosts: 1, Ports: 4, Open: 1, Closed: 2, Filtered: 1,
			HostDetails: []Host{{IP: "192.0.2.1", Up: true, Open: 1, Closed: 2, Filtered: 1}}},
	}
}

// rendered writes a report in one format.
func rendered(t *testing.T, format string, r Report, text TextOptions) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteReportWith(&b, format, r, text); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestEveryFormatSpeaksOfAHalfOpenScanInItsOwnWords checks the words that
// depend on how the ports were scanned, in each format that has any: the
// reason given for ports that are counted and not listed, and what shows
// the host to be up. A scan by connection keeps the words it had.
func TestEveryFormatSpeaksOfAHalfOpenScanInItsOwnWords(t *testing.T) {
	half := halfOpenReport()
	text := rendered(t, FormatText, half, TextOptions{Reasons: true, Width: wordingWidth})
	for _, want := range []string{
		"Host is up: a port answered a SYN with a SYN-ACK.",
		"2 closed tcp ports (reset)", "1 filtered tcp port (no-answer or unreachable)",
		"22/tcp  open   syn-ack",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the readable report lacks %q:\n%s", want, text)
		}
	}
	for _, stale := range []string{"refused", "connected", "connection"} {
		if strings.Contains(text, stale) {
			t.Errorf("the readable report of a half-open scan speaks of %q:\n%s", stale, text)
		}
	}
	doc := rendered(t, FormatXML, half, TextOptions{})
	for _, want := range []string{
		`<scaninfo type="syn" protocol="tcp"`, `<status state="up" reason="syn-ack"`,
		`<extrareasons reason="reset" count="2"`, `<state state="open" reason="syn-ack"`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the XML document lacks %s:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "conn-refused") {
		t.Errorf("the XML document of a half-open scan speaks of a refused connection:\n%s", doc)
	}
	if lines := rendered(t, FormatJSONLines, half, TextOptions{}); !strings.Contains(lines, `"reason":"syn-ack"`) {
		t.Errorf("the JSON lines lack the reason:\n%s", lines)
	}

	byConnection := half
	byConnection.Scan = ""
	byConnection.Records = []Record{{Host: "192.0.2.1", IP: "192.0.2.1", Port: 22, Protocol: ProtocolTCP, State: StateOpen, Service: "ssh"}}
	text = rendered(t, FormatText, byConnection, TextOptions{Reasons: true})
	for _, want := range []string{"Host is up: a port accepted a connection.", "2 closed tcp ports (refused)", "22/tcp  open   connected"} {
		if !strings.Contains(text, want) {
			t.Errorf("the readable report of a scan by connection lacks %q:\n%s", want, text)
		}
	}
	doc = rendered(t, FormatXML, byConnection, TextOptions{})
	for _, want := range []string{`<scaninfo type="connect"`, `<extrareasons reason="conn-refused" count="2"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("the XML document of a scan by connection lacks %s", want)
		}
	}
}

// TestAHostThatAnsweredNoSynSaysSo checks the sentence for a host that
// did not answer, which names what was tried.
func TestAHostThatAnsweredNoSynSaysSo(t *testing.T) {
	down := hostReport{Host: Host{IP: "192.0.2.9", Filtered: 4}}
	if got, want := hostStatus(ScanSYN, down, false), "Host did not answer: none of the 4 ports tried answered a SYN."; got != want {
		t.Errorf("hostStatus = %q, want %q", got, want)
	}
	if got, want := hostStatus(ScanConnect, down, false), "Host did not answer: none of the 4 ports tried accepted or refused a connection."; got != want {
		t.Errorf("hostStatus = %q, want %q", got, want)
	}
	if got := upReason(ScanSYN, Host{Up: true, Closed: 3}); got != "a port answered a SYN with a reset" {
		t.Errorf("upReason = %q", got)
	}
	if stateReason(ScanSYN, "half", ProtocolTCP) != "" || stateReason("", StateFiltered, ProtocolTCP) != ReasonNoAnswer {
		t.Error("a state the report does not know was given a reason, or silence was not")
	}
}
