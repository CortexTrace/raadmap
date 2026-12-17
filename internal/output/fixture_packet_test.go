package output

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// packetReport is a scan made of packets of RaadMap's own making: an ACK
// scan of three TCP ports, an SCTP INIT scan of two, an IP protocol scan of
// every protocol number, and the route traced to the address that answered.
// The second address answered nothing. Like the other fixtures it names
// loopback addresses only.
func packetReport() Report {
	host := "127.0.0.1"
	records := []Record{
		{Host: host, IP: host, Port: 22, Protocol: ProtocolTCP, State: StateUnfiltered, Service: ServiceUnknown, ServiceGuess: "ssh", Reason: ReasonReset},
		{Host: host, IP: host, Port: 443, Protocol: ProtocolTCP, State: StateFiltered, Service: ServiceUnknown, ServiceGuess: "https", Reason: ReasonNoAnswer},
		{Host: host, IP: host, Port: 3868, Protocol: ProtocolSCTP, State: StateOpen, Service: ServiceUnknown, ServiceGuess: "diameter", Reason: ReasonInitAck},
		{Host: host, IP: host, Port: 2905, Protocol: ProtocolSCTP, State: StateClosed, Service: ServiceUnknown, ServiceGuess: "m3ua", Reason: ReasonAbort},
		{Host: host, IP: host, Port: 1, Protocol: ProtocolIP, State: StateOpen, Service: "icmp", Reason: ReasonProtocolResponse},
		{Host: host, IP: host, Port: 6, Protocol: ProtocolIP, State: StateOpen, Service: "tcp", Reason: ReasonProtocolResponse},
		{Host: host, IP: host, Port: 17, Protocol: ProtocolIP, State: StateOpen, Service: "udp", Reason: ReasonPortUnreachable},
		{Host: host, IP: host, Port: 47, Protocol: ProtocolIP, State: StateClosed, Service: "gre", Reason: ReasonProtocolUnreachable},
		{Host: host, IP: host, Port: 50, Protocol: ProtocolIP, State: StateOpenFiltered, Service: "esp", Reason: ReasonNoAnswer},
	}
	protocols := make([]int, 256)
	for i := range protocols {
		protocols[i] = i
	}
	return Report{
		Version:          "0.1.0-dev",
		Args:             []string{"raadmap", "-sA", "-sY", "-sO", "--traceroute", "--show-all", "-p", "T:22,80,443,S:2905,3868", "127.0.0.1", "127.0.0.2"},
		Started:          fixtureStarted,
		Finished:         fixtureFinished,
		Scan:             ScanACK,
		Records:          records,
		ScannedPorts:     []int{22, 80, 443},
		ScannedSCTPPorts: []int{2905, 3868},
		ScannedProtocols: protocols,
		Stats: Stats{
			Hosts: 2, Ports: 3, Unfiltered: 2, Filtered: 4, Elapsed: fixtureElapsed,
			SCTPPorts: 2, SCTP: PortCounts{Open: 1, Closed: 1, Filtered: 2},
			Protocols: 256, ProtocolCounts: PortCounts{Open: 3, Closed: 250, OpenFiltered: 259},
			HostDetails: []Host{
				{IP: host, Up: true, LatencyMS: 0.08, Unfiltered: 2, Filtered: 1, FoundBy: FoundACK, FoundReason: ReasonReset,
					SCTP: &PortCounts{Open: 1, Closed: 1}, Protocols: &PortCounts{Open: 3, Closed: 250, OpenFiltered: 3},
					Route: &Route{Protocol: ProtocolTCP, Probe: RouteACK, Port: 22, Reached: true, Hops: []Hop{
						{TTL: 1, IP: "127.0.0.254", RTTMS: 0.21, Names: []string{"gateway.lab.test"}},
						{TTL: 2},
						{TTL: 3, IP: host, RTTMS: 0.4},
					}}},
				{IP: "127.0.0.2", Filtered: 3, SCTP: &PortCounts{Filtered: 2}, Protocols: &PortCounts{OpenFiltered: 256},
					Rejected: map[string]map[string]int{ProtocolTCP: {ReasonAdminProhibited: 2}}},
			},
		},
	}
}

// finAckReport is a FIN-ACK scan (-sM) of three TCP ports of an address
// that drops the probe at its one listening port, as some systems derived
// from BSD do.
func finAckReport() Report {
	host := "127.0.0.1"
	return Report{
		Version:      "0.1.0-dev",
		Args:         []string{"raadmap", "-sM", "-p", "22,80,443", host},
		Started:      fixtureStarted,
		Finished:     fixtureFinished,
		Scan:         ScanMaimon,
		ScannedPorts: []int{22, 80, 443},
		Records: []Record{{Host: host, IP: host, Port: 80, Protocol: ProtocolTCP, State: StateOpenFiltered,
			Service: ServiceUnknown, ServiceGuess: "http", Reason: ReasonNoAnswer}},
		Stats: Stats{Hosts: 1, Ports: 3, Closed: 2, OpenFiltered: 1, Elapsed: fixtureElapsed,
			HostDetails: []Host{{IP: host, Up: true, LatencyMS: 0.05, Closed: 2, OpenFiltered: 1}}},
	}
}

// TestTheReadableReportShowsThePacketScans checks what the text report
// says of the packet fixture: each transport with its own unit, the states
// only these scans give, what shows the host up, the totals of each and
// the route.
func TestTheReadableReportShowsThePacketScans(t *testing.T) {
	raw := string(render(t, FormatText, packetReport()))
	// The report wraps its lines; the words are compared.
	text := strings.Join(strings.Fields(raw), " ")
	for _, want := range []string{
		"22/tcp unfiltered",
		"3868/sctp open",
		"17/ip open",
		"47/ip closed",
		"Not shown: 1 unfiltered tcp port (reset), 249 closed ip protocols (protocol-unreachable), 2 open|filtered ip protocols (no-answer)",
		"3 TCP ports each: 0 open, 0 closed, 4 filtered, 2 unfiltered; 2 SCTP ports each: 1 open, 1 closed, 2 filtered; 256 IP",
		"Route: 3 hops, traced by TCP ACK to port 22",
		"1 0.21 ms gateway.lab.test (127.0.0.254)",
		"2 no answer",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text report lacks %q:\n%s", want, raw)
		}
	}
	if !strings.Contains(raw, "1    0.21 ms  gateway.lab.test (127.0.0.254)\n2             no answer\n") {
		t.Errorf("the hops are not in aligned columns:\n%s", raw)
	}
	if !strings.Contains(raw, "PORT       STATE") {
		t.Errorf("a table that mixes ports and protocols is not headed PORT:\n%s", raw)
	}
	protocols := packetReport()
	protocols.Records = slices.DeleteFunc(protocols.Records, func(r Record) bool { return r.Protocol != ProtocolIP })
	if only := string(render(t, FormatText, protocols)); !strings.Contains(only, "PROTOCOL  STATE") {
		t.Errorf("a table of IP protocols alone is not headed PROTOCOL:\n%s", only)
	}
	fin := string(render(t, FormatText, finAckReport()))
	if !strings.Contains(fin, "80/tcp  open|filtered") || !strings.Contains(fin, "Not shown: 2 closed tcp ports (reset)") {
		t.Errorf("the FIN-ACK report:\n%s", fin)
	}
}

// TestEveryFormatCarriesTheRoute reads the route back out of the JSON
// lines, the XML document and the line form.
func TestEveryFormatCarriesTheRoute(t *testing.T) {
	r := packetReport()
	var fromJSON *Route
	for _, line := range strings.Split(strings.TrimSpace(string(render(t, FormatJSONLines, r))), "\n") {
		var entry struct {
			Record string `json:"record"`
			IP     string `json:"ip"`
			Route  *Route `json:"route"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("%v in %s", err, line)
		}
		if entry.Record == hostRecordKind && entry.IP == "127.0.0.1" {
			fromJSON = entry.Route
		}
	}
	if fromJSON == nil || fromJSON.Probe != RouteACK || len(fromJSON.Hops) != 3 || fromJSON.Hops[0].Names[0] != "gateway.lab.test" || !fromJSON.Reached {
		t.Errorf("JSON lines carry the route %+v", fromJSON)
	}

	var doc struct {
		ScanInfo []struct {
			Type     string `xml:"type,attr"`
			Protocol string `xml:"protocol,attr"`
		} `xml:"scaninfo"`
		Hosts []struct {
			Trace *struct {
				Port  int    `xml:"port,attr"`
				Proto string `xml:"proto,attr"`
				Probe string `xml:"https://github.com/CortexTrace/raadmap/xmlns/1 probe,attr"`
				Hops  []struct {
					TTL    int    `xml:"ttl,attr"`
					IPAddr string `xml:"ipaddr,attr"`
				} `xml:"hop"`
			} `xml:"trace"`
			Ports struct {
				Ports []struct {
					Protocol string `xml:"protocol,attr"`
					PortID   int    `xml:"portid,attr"`
				} `xml:"port"`
			} `xml:"ports"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal(render(t, FormatXML, r), &doc); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, info := range doc.ScanInfo {
		kinds = append(kinds, info.Type+"/"+info.Protocol)
	}
	if strings.Join(kinds, " ") != "ack/tcp sctpinit/sctp ipproto/ip" {
		t.Errorf("XML scan info %v", kinds)
	}
	trace := doc.Hosts[0].Trace
	if trace == nil || trace.Port != 22 || trace.Proto != ProtocolTCP || trace.Probe != RouteACK || len(trace.Hops) != 2 || trace.Hops[1].TTL != 3 {
		t.Errorf("XML trace %+v", trace)
	}
	if doc.Hosts[1].Trace != nil {
		t.Errorf("an address that was not traced has a trace element")
	}

	grep := string(render(t, FormatGrep, r))
	for _, want := range []string{
		"Route: TCP ACK to port 22; 1 127.0.0.254 0.21 ms, 2 no answer, 3 127.0.0.1 0.40 ms",
		"Protocols: 1/open/icmp/, 6/open/tcp/, 17/open/udp/, 47/closed/gre/, 50/open|filtered/esp/",
		"3868/open/sctp//diameter?//",
		"Ignored Protocol State: closed (249)",
	} {
		if !strings.Contains(grep, want) {
			t.Errorf("the line form lacks %q:\n%s", want, grep)
		}
	}
}

// TestAHostFoundByDiscoveryAloneSaysHow covers an address that no port of
// the scan answered, found up by host discovery: the readable report and
// the XML status say what it answered, by the method and the answer.
func TestAHostFoundByDiscoveryAloneSaysHow(t *testing.T) {
	for _, c := range []struct {
		by, reason, text, xml string
	}{
		{FoundACK, ReasonReset, "a port answered an ACK with a reset", "reset"},
		{FoundEcho, ReasonEchoReply, "it answered an echo request", "echo-reply"},
		{FoundUDP, ReasonPortUnreachable, "the host reported a UDP port closed", xmlReasonPortUnreachable},
		{FoundConnection, ReasonConnected, "a discovery port accepted a connection", xmlReasonAccepted},
		{FoundSCTP, ReasonAbort, "an SCTP port answered an INIT with an ABORT", "abort"},
	} {
		h := Host{IP: "127.0.0.1", Up: true, FoundBy: c.by, FoundReason: c.reason}
		if got := upReason(ScanConnect, h); got != c.text {
			t.Errorf("%s %s: up reason %q, want %q", c.by, c.reason, got, c.text)
		}
		if got := xmlStatusOf(ScanConnect, h); string(got.Reason) != c.xml {
			t.Errorf("%s %s: XML status reason %q, want %q", c.by, c.reason, got.Reason, c.xml)
		}
	}
}

// TestARouteSaysWhichProbeTracedIt holds Route.TracedBy to its words for
// every probe, to the probe each protocol had before routes named one, and
// to a protocol's own name for a probe it does not know, which it never
// repeats.
func TestARouteSaysWhichProbeTracedIt(t *testing.T) {
	for _, c := range []struct {
		route Route
		want  string
	}{
		{Route{Protocol: ProtocolTCP, Probe: RouteSYN, Port: 80}, "TCP SYN to port 80"},
		{Route{Protocol: ProtocolTCP, Probe: RouteACK, Port: 80}, "TCP ACK to port 80"},
		{Route{Protocol: ProtocolTCP, Probe: RouteFINACK, Port: 80}, "TCP FIN-ACK to port 80"},
		{Route{Protocol: ProtocolSCTP, Probe: RouteINIT, Port: 5060}, "SCTP INIT to port 5060"},
		{Route{Protocol: ProtocolUDP, Probe: RouteDatagram, Port: 33434}, "UDP to port 33434"},
		{Route{Protocol: RouteICMP, Probe: RouteEcho}, "echo request"},
		{Route{Protocol: RouteICMP, Probe: RouteTimestamp}, "timestamp request"},
		{Route{Protocol: RouteICMP, Probe: RouteMask}, "address mask request"},
		{Route{Protocol: ProtocolTCP, Port: 22}, "TCP SYN to port 22"},
		{Route{Protocol: RouteICMP}, "echo request"},
		{Route{Protocol: ProtocolTCP, Probe: "\x1b[2Jsyn", Port: 22}, "TCP to port 22"},
		{Route{Protocol: "\x1b[2J"}, "a probe"},
	} {
		if got := c.route.TracedBy(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.route, got, c.want)
		}
	}
}

// TestEveryUnreachableCodeHasItsReason holds UnreachableReason to the codes
// of the standards: each IPv4 and IPv6 code a reason of its own, the two
// port unreachable codes and the administrative prohibitions of both
// families sharing theirs, and a code no standard defines the generic
// reason.
func TestEveryUnreachableCodeHasItsReason(t *testing.T) {
	for _, c := range []struct {
		v6   bool
		code uint8
		want string
	}{
		{false, 0, ReasonNetUnreachable}, {false, 1, ReasonHostUnreachable}, {false, 2, ReasonProtocolUnreachable},
		{false, 3, ReasonPortUnreachable}, {false, 4, ReasonFragmentationNeeded}, {false, 5, ReasonSourceRouteFailed},
		{false, 6, ReasonNetUnknown}, {false, 7, ReasonHostUnknown}, {false, 8, ReasonHostIsolated},
		{false, 9, ReasonNetProhibited}, {false, 10, ReasonHostProhibited}, {false, 11, ReasonNetUnreachableTOS},
		{false, 12, ReasonHostUnreachableTOS}, {false, 13, ReasonAdminProhibited}, {false, 14, ReasonPrecedenceViolation},
		{false, 15, ReasonPrecedenceCutoff}, {false, 16, ReasonUnreachable},
		{true, 0, ReasonNoRoute}, {true, 1, ReasonAdminProhibited}, {true, 2, ReasonBeyondScope},
		{true, 3, ReasonAddressUnreachable}, {true, 4, ReasonPortUnreachable}, {true, 5, ReasonSourcePolicy},
		{true, 6, ReasonRejectRoute}, {true, 7, ReasonUnreachable},
	} {
		if got := UnreachableReason(c.v6, c.code); got != c.want {
			t.Errorf("IPv6 %v, code %d: %q, want %q", c.v6, c.code, got, c.want)
		}
	}
}

// TestAnAddressUpBecauseToldSaysSo renders, in every format, a FIN-ACK
// scan with host discovery skipped (-Pn) of an address that answered
// nothing. Each format has it up, and says it is up because -Pn said so;
// none says it is down or that it did not answer.
func TestAnAddressUpBecauseToldSaysSo(t *testing.T) {
	r := finAckReport()
	r.Args = []string{"raadmap", "-Pn", "-sM", "-p", "22,80,443", "127.0.0.1"}
	r.Stats.Closed, r.Stats.OpenFiltered = 0, 3
	r.Stats.HostDetails = []Host{{IP: "127.0.0.1", Up: true, FoundBy: FoundAssumed, FoundReason: ReasonSkipDiscovery, OpenFiltered: 3}}
	text := strings.Join(strings.Fields(string(render(t, FormatText, r))), " ")
	html := string(render(t, FormatHTML, r))
	for format, out := range map[string]string{"text": text, "HTML": html} {
		if !strings.Contains(out, "Host is up because -Pn said so: host discovery was skipped, and none of the 3 ports tried drew an answer from it.") {
			t.Errorf("the %s report does not say the address is up because -Pn said so:\n%s", format, out)
		}
	}
	for format, out := range map[string]string{
		"text": text, "HTML": html, "line form": string(render(t, FormatGrep, r)),
		"XML": string(render(t, FormatXML, r)), "JSON lines": string(render(t, FormatJSONLines, r)),
	} {
		// The HTML report's tile of addresses that are down keeps its own
		// label, under a count of none; the address's own lines never say it.
		for _, never := range []string{"Host did not answer", "Down", `state="down"`, `"up":false`} {
			if strings.Contains(out, never) {
				t.Errorf("the %s report says %q of an address up because -Pn said so", format, never)
			}
		}
	}
	if xml := string(render(t, FormatXML, r)); !strings.Contains(xml, `<status state="up" reason="user-set"`) {
		t.Errorf("the XML status is not up by the operator's word:\n%s", xml)
	}
	if grep := string(render(t, FormatGrep, r)); !strings.Contains(grep, "Status: Up") {
		t.Errorf("the line form does not say the address is up:\n%s", grep)
	}
	if lines := string(render(t, FormatJSONLines, r)); !strings.Contains(lines, `"found_by":"assumed","found_reason":"skip-discovery"`) {
		t.Errorf("the JSON lines do not say why the address is up:\n%s", lines)
	}
}

// TestTheTableGroupsPortsByTransport holds sortRecords to its order: TCP
// ports first, then UDP, then SCTP, then the IP protocols, each by number,
// so a protocol number is never read among the ports of another transport.
func TestTheTableGroupsPortsByTransport(t *testing.T) {
	records := []Record{
		{Port: 41, Protocol: ProtocolIP}, {Port: 22, Protocol: ProtocolTCP}, {Port: 6, Protocol: ProtocolIP},
		{Port: 5060, Protocol: ProtocolSCTP}, {Port: 53, Protocol: ProtocolUDP}, {Port: 1, Protocol: ProtocolIP},
		{Port: 17, Protocol: ProtocolTCP},
	}
	sortRecords(records)
	var got []string
	for _, rec := range records {
		got = append(got, fmt.Sprintf("%d/%s", rec.Port, rec.Protocol))
	}
	want := "17/tcp 22/tcp 53/udp 5060/sctp 1/ip 6/ip 41/ip"
	if strings.Join(got, " ") != want {
		t.Errorf("records in the order %v, want %s", got, want)
	}
}

// TestARejectReasonFromAResumedFileIsMadeSafe gives an address a rejected
// count under a reason holding control bytes and a backslash, as a
// hand-edited file --resume loads may, and checks that no format prints the
// bytes and that each makes the reason safe exactly once: the readable
// report and the page by Sanitise, the XML by its own text type, never by
// both.
func TestARejectReasonFromAResumedFileIsMadeSafe(t *testing.T) {
	const reason = "admin\\x\x1b[2J\x00\u202eprohibited"
	r := packetReport()
	r.Stats.HostDetails[1].Rejected = map[string]map[string]int{ProtocolTCP: {reason: 2}}
	text := render(t, FormatText, r)
	assertPrintable(t, text, "\n")
	assertPrintable(t, htmlOf(t, r, TextOptions{MaxSilentHosts: -1}), "\n")
	once, twice := Sanitise(reason), Sanitise(Sanitise(reason))
	if !strings.Contains(string(text), once) {
		t.Error("the reason is not on the readable report in its safe form")
	}
	xml := string(render(t, FormatXML, r))
	assertPrintable(t, []byte(xml), "\n\t")
	if !strings.Contains(xml, once) || strings.Contains(xml, twice) {
		t.Errorf("the XML does not carry the reason made safe exactly once")
	}
}
