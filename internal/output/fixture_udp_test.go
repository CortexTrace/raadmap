package output

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
	"testing"
)

// udpPortsEach is how many UDP ports the UDP fixture says were tried on
// each address.
const udpPortsEach = 100

// udpReport is a scan of TCP and UDP ports in one run: an address with a
// UDP port in each of the four states a UDP port can be in, most of its
// closed ports not listed, and an address silent on every port. Like the
// other fixtures it names loopback addresses only.
func udpReport() Report {
	records := []Record{
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 53, Protocol: ProtocolUDP, State: StateOpen, Service: "dns",
			Product: "CoreDNS", Version: "1.12.0", FingerprintID: "coredns-version-bind-udp", Reason: ReasonUDPResponse,
			CPE:      []string{"cpe:2.3:a:coredns.io:coredns:1.12.0:*:*:*:*:*:*:*"},
			Evidence: NewEvidence("udp-dns-version-bind", false, []byte("TM\x80\x00\x00\x01\x00\x01\x0eCoreDNS-1.12.0"))},
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 53, Protocol: ProtocolTCP, State: StateOpen, Service: "dns",
			Product: "CoreDNS", Version: "1.12.0", FingerprintID: "coredns-version-bind", Reason: ReasonConnected},
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 69, Protocol: ProtocolUDP, State: StateClosed,
			Service: ServiceUnknown, ServiceGuess: "tftp", Reason: ReasonPortUnreachable},
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 161, Protocol: ProtocolUDP, State: StateOpenFiltered,
			Service: ServiceUnknown, ServiceGuess: "snmp", Reason: ReasonNoAnswer},
		{Host: "127.0.0.1", IP: "127.0.0.1", Port: 500, Protocol: ProtocolUDP, State: StateFiltered,
			Service: ServiceUnknown, ServiceGuess: "isakmp", Reason: ReasonUnreachable},
	}
	return Report{
		Version:         "0.1.0-dev",
		Args:            []string{"raadmap", "-sU", "-sT", "-p", "T:53,80,U:top100", "127.0.0.1", "127.0.0.2"},
		Started:         fixtureStarted,
		Finished:        fixtureFinished,
		Records:         records,
		ScannedPorts:    []int{53, 80},
		ScannedUDPPorts: append(firstPorts(udpPortsEach-1), 500),
		Stats: Stats{
			Hosts: 2, Ports: 2, Open: 1, Closed: 1, Filtered: 2, Elapsed: fixtureElapsed,
			UDPPorts: udpPortsEach, UDP: PortCounts{Open: 1, Closed: 97, Filtered: 1, OpenFiltered: 101},
			HostDetails: []Host{
				{IP: "127.0.0.1", Up: true, LatencyMS: 0.31, Open: 1, Closed: 1,
					UDP: &PortCounts{Open: 1, Closed: 97, Filtered: 1, OpenFiltered: 1}},
				{IP: "127.0.0.2", Filtered: 2, UDP: &PortCounts{OpenFiltered: udpPortsEach}},
			},
		},
	}
}

// TestTheReadableReportNamesEachTransport checks what the text report says
// of a scan with UDP ports: each port with its transport, the ports it does
// not list counted by transport and state with the reason, an address
// silent on every port, and totals for each transport.
func TestTheReadableReportNamesEachTransport(t *testing.T) {
	text := textOf(t, udpReport(), TextOptions{})
	for _, want := range []string{
		"53/tcp   open",
		"53/udp   open",
		"161/udp  open|filtered",
		"69/udp   closed",
		"500/udp  filtered",
		"Not shown: 1 closed tcp port (refused), 96 closed udp ports (port-unreachable)",
		"Host did not answer: none of the 102 ports tried drew an answer from it.",
		"2 TCP ports each: 1 open, 1 closed, 2 filtered; 100 UDP",
		"ports each: 1 open, 97 closed, 1 filtered, 101 open|filtered.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text report lacks %q:\n%s", want, text)
		}
	}
}

// TestAUDPOnlyReportCountsUDPAlone checks the closing line of a scan that
// tried no TCP port, and what shows a host is up when only UDP answered.
func TestAUDPOnlyReportCountsUDPAlone(t *testing.T) {
	r := Report{
		Records: []Record{{Host: "127.0.0.1", IP: "127.0.0.1", Port: 53, Protocol: ProtocolUDP, State: StateOpen, Service: "dns"}},
		Stats: Stats{Hosts: 2, UDPPorts: 3, UDP: PortCounts{Open: 1, Closed: 5},
			HostDetails: []Host{
				{IP: "127.0.0.1", Up: true, UDP: &PortCounts{Open: 1, Closed: 2}},
				{IP: "127.0.0.2", Up: true, UDP: &PortCounts{Closed: 3}},
			}},
	}
	text := textOf(t, r, TextOptions{Reasons: true})
	for _, want := range []string{
		"3 UDP ports each: 1 open, 5 closed, 0 filtered, 0",
		"Host is up: a UDP port answered.",
		"Host is up: the host reported a UDP port closed.",
		"All 3 scanned udp ports are closed (port-unreachable).",
		"53/udp  open   udp-response",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text report lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "TCP") {
		t.Errorf("a scan of UDP ports alone speaks of TCP:\n%s", text)
	}
}

// TestEveryFormatAgreesOnTheUDPCounts reads the UDP counts back out of the
// JSON lines, the XML document and the line form, and holds each to the
// report's own figures: per address and, where the format has them, for the
// whole scan.
func TestEveryFormatAgreesOnTheUDPCounts(t *testing.T) {
	r := udpReport()
	want := *r.Stats.HostDetails[0].UDP

	var fromJSON PortCounts
	udpLines := 0
	for _, line := range strings.Split(strings.TrimSpace(string(render(t, FormatJSONLines, r))), "\n") {
		var entry struct {
			Record   string      `json:"record"`
			IP       string      `json:"ip"`
			Protocol string      `json:"protocol"`
			UDP      *PortCounts `json:"udp"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("%v in %s", err, line)
		}
		if entry.Record == hostRecordKind && entry.IP == "127.0.0.1" && entry.UDP != nil {
			fromJSON = *entry.UDP
		}
		if entry.Protocol == ProtocolUDP {
			udpLines++
		}
	}
	if fromJSON != want || udpLines != 4 {
		t.Errorf("JSON lines: UDP counts %+v on %d UDP lines, want %+v on 4", fromJSON, udpLines, want)
	}

	var doc struct {
		ScanInfo []struct {
			Type     string `xml:"type,attr"`
			Protocol string `xml:"protocol,attr"`
			Count    int    `xml:"numservices,attr"`
		} `xml:"scaninfo"`
		Hosts []struct {
			Extra []struct {
				State   string `xml:"state,attr"`
				Count   int    `xml:"count,attr"`
				Reasons struct {
					Proto  string `xml:"proto,attr"`
					Reason string `xml:"reason,attr"`
				} `xml:"extrareasons"`
			} `xml:"ports>extraports"`
			Ports []struct {
				Protocol string `xml:"protocol,attr"`
				State    struct {
					State  string `xml:"state,attr"`
					Reason string `xml:"reason,attr"`
				} `xml:"state"`
			} `xml:"ports>port"`
			UDP *xmlUDPCounts `xml:"hostdetail>udp"`
		} `xml:"host"`
		Totals struct {
			Ports int           `xml:"ports,attr"`
			UDP   *xmlUDPCounts `xml:"udp"`
		} `xml:"runstats>totals"`
	}
	if err := xml.Unmarshal(render(t, FormatXML, r), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.ScanInfo) != 2 || doc.ScanInfo[0].Protocol != ProtocolTCP || doc.ScanInfo[1].Protocol != ProtocolUDP ||
		doc.ScanInfo[1].Type != "udp" || doc.ScanInfo[1].Count != udpPortsEach {
		t.Errorf("scaninfo = %+v, want one entry for the TCP ports and one for the UDP ports", doc.ScanInfo)
	}
	first := doc.Hosts[0]
	if first.UDP == nil || first.UDP.Open != want.Open || first.UDP.Closed != want.Closed || first.UDP.Filtered != want.Filtered ||
		first.UDP.OpenFiltered != want.OpenFiltered || first.UDP.Ports != udpPortsEach {
		t.Errorf("XML host UDP counts = %+v, want %+v", first.UDP, want)
	}
	if doc.Totals.UDP == nil || doc.Totals.UDP.OpenFiltered != r.Stats.UDP.OpenFiltered || doc.Totals.UDP.Closed != r.Stats.UDP.Closed || doc.Totals.Ports != 2 {
		t.Errorf("XML totals = %+v with UDP %+v", doc.Totals, doc.Totals.UDP)
	}
	udpClosedHidden := 0
	for _, extra := range first.Extra {
		if extra.Reasons.Proto == ProtocolUDP && extra.State == StateClosed {
			udpClosedHidden = extra.Count
			if extra.Reasons.Reason != xmlReasonPortUnreachable {
				t.Errorf("closed UDP ports not listed carry the reason %q", extra.Reasons.Reason)
			}
		}
	}
	listed := map[string]string{}
	for _, port := range first.Ports {
		if port.Protocol == ProtocolUDP {
			listed[port.State.State] = port.State.Reason
		}
	}
	if udpClosedHidden+1 != want.Closed || listed[StateOpen] != xmlReasonUDPResponse || listed[StateOpenFiltered] != xmlReasonNoResponse {
		t.Errorf("XML: %d closed UDP ports not listed and listed states %v; want %d and the reasons of each state", udpClosedHidden, listed, want.Closed-1)
	}

	grep := string(render(t, FormatGrep, r))
	for _, wantField := range []string{
		"53/open/tcp//dns//CoreDNS 1.12.0/", "53/open/udp//dns//CoreDNS 1.12.0/", "161/open|filtered/udp//snmp?///",
		"Ignored State: closed (1)",
		fmt.Sprintf("Ignored UDP State: closed (%d)", want.Closed-1),
		fmt.Sprintf("Ignored UDP State: open|filtered (%d)", udpPortsEach),
	} {
		if !strings.Contains(grep, wantField) {
			t.Errorf("the line form lacks %q:\n%s", wantField, grep)
		}
	}
}

// TestATCPReportSaysNothingOfUDP checks that a scan of TCP ports alone is
// written as it was before UDP scanning existed: no UDP count in any
// format.
func TestATCPReportSaysNothingOfUDP(t *testing.T) {
	for _, format := range Formats() {
		if out := string(render(t, format, fullReport())); strings.Contains(strings.ToLower(out), "udp") {
			t.Errorf("the %s report of a TCP scan mentions UDP", format)
		}
	}
}
