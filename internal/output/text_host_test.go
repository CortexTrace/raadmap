package output

import (
	"strconv"
	"strings"
	"testing"
)

// This file tests what the text report says about an address as a whole and
// the options that change it.

func TestLatencyText(t *testing.T) {
	for ms, want := range map[float64]string{
		0.004: "0.004 ms", 0.045: "0.045 ms", 0.42: "0.42 ms", 5.536: "5.54 ms", 42: "42 ms", 99.96: "100 ms",
		120.5: "120 ms", 2500: "2500 ms",
	} {
		if got := latencyText(ms); got != want {
			t.Errorf("latencyText(%v) = %q, want %q", ms, got, want)
		}
	}
}

func TestTextReasons(t *testing.T) {
	text := textOf(t, fullReport(), TextOptions{Reasons: true})
	wantLines(t, text,
		"Host is up: a port accepted a connection (0.42 ms median latency).",
		"PORT      STATE     REASON       SERVICE   VERSION",
		"22/tcp    open      connected    ssh       OpenSSH 9.6p1 Debian 4 (protocol 2.0; Linux)",
		"23/tcp    closed    refused      telnet?",
		"25/tcp    filtered  no-answer    smtp?",
		"111/tcp   filtered  unreachable  unknown",
	)
	if strings.Contains(text, "Reason:") {
		t.Error("the reason is printed under a port although the table has a column for it")
	}
	brief := textOf(t, fullReport(), TextOptions{Reasons: true, Detail: DetailBrief})
	wantLines(t, brief, "23/tcp    closed    refused      telnet?")

	// A record with no reason of its own gets the one its state implies, and
	// an address that only refused connections says so.
	r := Report{
		Records: []Record{{Host: "127.0.0.1", IP: "127.0.0.1", Port: 81, Protocol: ProtocolTCP, State: StateClosed, Service: ServiceUnknown}},
		Stats:   Stats{Hosts: 1, Ports: 1, Closed: 1, HostDetails: []Host{{IP: "127.0.0.1", Up: true, Closed: 1}}},
	}
	wantLines(t, textOf(t, r, TextOptions{Reasons: true}),
		"Host is up: a port refused a connection.",
		"81/tcp  closed  refused  unknown",
	)
}

// silentScan is a scan of n addresses of which only the first answered.
func silentScan(n int) Report {
	r := Report{Stats: Stats{Hosts: n, Ports: 100, Open: 1, Closed: 99, Filtered: (n - 1) * 100}}
	r.Stats.HostDetails = append(r.Stats.HostDetails, Host{IP: "127.0.0.1", Up: true, Open: 1, Closed: 99})
	r.Records = []Record{{Host: "127.0.0.1", IP: "127.0.0.1", Port: 22, Protocol: ProtocolTCP, State: StateOpen, Service: "ssh"}}
	for i := 2; i <= n; i++ {
		r.Stats.HostDetails = append(r.Stats.HostDetails, Host{IP: "127.0.0." + strconv.Itoa(i), Filtered: 100})
	}
	return r
}

func TestTextCountsManySilentHostsInsteadOfListingThem(t *testing.T) {
	few := textOf(t, silentScan(DefaultMaxSilentHosts+1), TextOptions{})
	if got := strings.Count(few, "Scan report for "); got != DefaultMaxSilentHosts+1 {
		t.Errorf("%d addresses listed, want every one while the silent ones are within the limit", got)
	}
	if strings.Contains(few, "Not listed:") {
		t.Error("the report says addresses were left out when none was")
	}

	many := silentScan(DefaultMaxSilentHosts + 2)
	standard := textOf(t, many, TextOptions{})
	if got := strings.Count(standard, "Scan report for "); got != 1 {
		t.Errorf("%d addresses listed, want only the one that answered", got)
	}
	wantLines(t, standard,
		"Not listed: 11 addresses that did not answer; the JSON lines and XML reports list every one.",
		"RaadMap done: 12 addresses scanned (1 up), 100 ports each: 1 open, 99 closed, 1100 filtered.",
	)
	for name, o := range map[string]TextOptions{"full detail": {Detail: DetailFull}, "a negative limit": {MaxSilentHosts: -1},
		"a limit that fits them": {MaxSilentHosts: 11}} {
		if got := strings.Count(textOf(t, many, o), "Scan report for "); got != 12 {
			t.Errorf("%s: %d addresses listed, want all 12", name, got)
		}
	}
	if got := strings.Count(textOf(t, many, TextOptions{MaxSilentHosts: 3}), "Scan report for "); got != 1 {
		t.Errorf("a limit of 3: %d addresses listed, want 1", got)
	}
	// The other formats always list every address.
	if got := strings.Count(string(render(t, FormatGrep, many)), "\tStatus: "); got != 12 {
		t.Errorf("the line form lists %d addresses, want 12", got)
	}
	if got := strings.Count(string(render(t, FormatXML, many)), "<host "); got != 12 {
		t.Errorf("the XML lists %d addresses, want 12", got)
	}
}

// TestPortsNeverTriedAreSaid covers a scan that stopped early: one address
// was cut short and one was skipped, so some ports have no outcome at all and
// must not pass for closed or filtered.
func TestPortsNeverTriedAreSaid(t *testing.T) {
	r := Report{Stats: Stats{Hosts: 2, Ports: 100, Open: 1, Closed: 59, HostDetails: []Host{
		{IP: "127.0.0.1", Up: true, Open: 1, Closed: 59},
		{IP: "127.0.0.2"},
	}}}
	// Wide enough that the totals stay on one line.
	text := textOf(t, r, TextOptions{Width: 200})
	wantLines(t, text,
		"Not shown: 59 closed tcp ports (refused), 1 open tcp port (connected)",
		"Not tested: 40 tcp ports (the scan skipped this address or stopped before it reached them)",
		"Host did not answer.",
		"Not tested: 100 tcp ports (the scan skipped this address or stopped before it reached them)",
		"RaadMap done: 2 addresses scanned (1 up), 100 ports each: 1 open, 59 closed, 0 filtered, 140 not tested.",
	)
	xml := string(render(t, FormatXML, r))
	wantLines(t, xml, `<raad:hostdetail up="true" open="1" closed="59" filtered="0" untested="40">`,
		`<raad:hostdetail up="false" open="0" closed="0" filtered="0" untested="100">`)
	if whole := textOf(t, fullReport(), TextOptions{}); strings.Contains(whole, "Not tested") || strings.Contains(whole, "not tested") {
		t.Error("a scan that tried every port says some were not tested")
	}
}

// TestFooterOfARunThatScannedNoPort checks the totals of a run that only
// looked for the hosts that answer: it says no port was scanned and counts
// no outcomes.
func TestFooterOfARunThatScannedNoPort(t *testing.T) {
	r := Report{Stats: Stats{Hosts: 2, HostDetails: []Host{{IP: "127.0.0.1", Up: true}, {IP: "127.0.0.2"}}}}
	text := textOf(t, r, TextOptions{})
	if want := "RaadMap done: 2 addresses scanned (1 up), no port scanned.\n"; !strings.Contains(text, want) {
		t.Errorf("the totals lack %q:\n%s", want, text)
	}
	if strings.Contains(text, "0 open") {
		t.Errorf("a run that scanned no port counts outcomes:\n%s", text)
	}
}
