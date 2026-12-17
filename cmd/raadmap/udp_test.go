package main

import (
	"encoding/json"
	"encoding/xml"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// udpStandIn opens a loopback UDP port that answers every datagram with
// answer, or never answers when answer is empty, and returns the port.
func udpStandIn(t *testing.T, answer string) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			_, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if answer != "" {
				_, _ = conn.WriteToUDP([]byte(answer), from)
			}
		}
	}()
	return strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)
}

// unusedUDPPort returns a loopback UDP port nothing listens on.
func unusedUDPPort(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)
}

// udpTotals is the closing count of UDP ports in the readable report.
var udpTotals = regexp.MustCompile(`(\d+) UDP ports? each: (\d+) open, (\d+) closed, (\d+) filtered, (\d+) open\|filtered`)

// TestAUDPScanCountsTheSameInEveryFormat runs the whole command over three
// loopback UDP ports and one TCP port, writes every format, and holds the
// four to one set of counts: one UDP port open, one closed and one
// open|filtered, beside the TCP port.
func TestAUDPScanCountsTheSameInEveryFormat(t *testing.T) {
	answering, silent, closed := udpStandIn(t, "pong"), udpStandIn(t, ""), unusedUDPPort(t)
	tcp := sshServer(t)
	base := filepath.Join(t.TempDir(), "scan")
	ports := "U:" + answering + "," + silent + "," + closed + ",T:" + tcp
	got := scanLoopback("", "-sU", "-sT", "--no-vuln", "-p", ports, "-oA", base, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("code %d, stderr %q", got.code, got.stderr)
	}
	read := func(extension string) string {
		data, err := os.ReadFile(base + "." + extension)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	// The readable report, on the screen and in its file.
	wantAll(t, "the report", got.stdout,
		answering+"/udp", "open", silent+"/udp", "open|filtered", tcp+"/tcp", "1 closed udp port (port-unreachable)")
	totals := udpTotals.FindStringSubmatch(flat(read("txt")))
	if totals == nil || strings.Join(totals[1:], " ") != "3 1 1 0 1" {
		t.Errorf("the report's UDP totals are %v, want 3 ports: 1 open, 1 closed, 0 filtered, 1 open|filtered", totals)
	}

	// The JSON lines.
	states := map[string]string{}
	var host struct {
		Open int `json:"open"`
		UDP  *struct {
			Open, Closed, Filtered int
			OpenFiltered           int `json:"open_filtered"`
		} `json:"udp"`
	}
	for _, line := range strings.Split(strings.TrimSpace(read("jsonl")), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		switch entry["record"] {
		case "host":
			if err := json.Unmarshal([]byte(line), &host); err != nil {
				t.Fatal(err)
			}
			continue
		case "run":
			continue
		}
		port := strconv.Itoa(int(entry["port"].(float64)))
		states[port+"/"+entry["protocol"].(string)] = entry["state"].(string)
	}
	if states[answering+"/udp"] != "open" || states[silent+"/udp"] != "open|filtered" || states[tcp+"/tcp"] != "open" || len(states) != 3 {
		t.Errorf("JSON lines list %v", states)
	}
	if host.UDP == nil || host.UDP.Open != 1 || host.UDP.Closed != 1 || host.UDP.Filtered != 0 || host.UDP.OpenFiltered != 1 || host.Open != 1 {
		t.Errorf("the host's line counts TCP open %d and UDP %+v", host.Open, host.UDP)
	}

	// The XML document.
	type counts struct {
		Ports        int `xml:"ports,attr"`
		Open         int `xml:"open,attr"`
		Closed       int `xml:"closed,attr"`
		Filtered     int `xml:"filtered,attr"`
		OpenFiltered int `xml:"open_filtered,attr"`
	}
	var doc struct {
		ScanInfo []struct {
			Protocol string `xml:"protocol,attr"`
			Count    int    `xml:"numservices,attr"`
		} `xml:"scaninfo"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
		} `xml:"host>ports>port"`
		Host   counts `xml:"host>hostdetail>udp"`
		Totals counts `xml:"runstats>totals>udp"`
	}
	if err := xml.Unmarshal([]byte(read("xml")), &doc); err != nil {
		t.Fatal(err)
	}
	want := counts{Ports: 3, Open: 1, Closed: 1, OpenFiltered: 1}
	if doc.Host != want || doc.Totals != want {
		t.Errorf("the XML counts UDP as %+v for the host and %+v for the scan, want %+v", doc.Host, doc.Totals, want)
	}
	if len(doc.ScanInfo) != 2 || doc.ScanInfo[0].Protocol != "tcp" || doc.ScanInfo[0].Count != 1 || doc.ScanInfo[1].Protocol != "udp" || doc.ScanInfo[1].Count != 3 {
		t.Errorf("the XML's scaninfo is %+v", doc.ScanInfo)
	}
	udpListed := 0
	for _, port := range doc.Ports {
		if port.Protocol == "udp" {
			udpListed++
		}
	}
	if udpListed != 2 || len(doc.Ports) != 3 {
		t.Errorf("the XML lists %d ports, %d of them UDP; want 3 and 2", len(doc.Ports), udpListed)
	}

	// The line form.
	wantAll(t, "the line form", read("grep"),
		answering+"/open/udp/", silent+"/open|filtered/udp/", tcp+"/open/tcp/", "Ignored UDP State: closed (1)")
}

// TestAUDPScanAloneScansNoTCPPort checks that -sU without -sT sends
// nothing to a TCP port: a TCP service on a scanned port number is not
// reported, and the report counts UDP ports only.
func TestAUDPScanAloneScansNoTCPPort(t *testing.T) {
	tcp := sshServer(t)
	got := scanToJSON("-sU", "--no-vuln", "-p", tcp, "127.0.0.1")
	if got.code != exitOK {
		t.Fatalf("code %d, stderr %q", got.code, got.stderr)
	}
	for _, rec := range portRecords(t, got.stdout) {
		if rec["protocol"] != "udp" {
			t.Errorf("a UDP scan reported a port of another transport: %v", rec)
		}
	}
	if !strings.Contains(got.stdout, `"udp":{`) {
		t.Errorf("the host's line carries no UDP counts:\n%s", got.stdout)
	}
}

// TestAUDPPortWithoutAUDPScanIsRefused checks the message a reader gets
// for naming a UDP port in a run that scans none.
func TestAUDPPortWithoutAUDPScanIsRefused(t *testing.T) {
	got := raadmap("", "-p", "U:53", "127.0.0.1")
	if got.code != exitUsage || !strings.Contains(got.stderr, `"U:53"`) || !strings.Contains(got.stderr, "-sU") || got.stdout != "" {
		t.Errorf("code %d, stderr %q; want a usage error that names the item and -sU", got.code, got.stderr)
	}
}

// udpRecordID is an invented record for the product of the test below.
const udpRecordID = "CVE-2099-88001"

// TestAProductFoundOverUDPIsMatchedLikeAnyOther hands the matcher a record
// as a UDP scan makes it, a memcached server identified from its answer on
// UDP port 11211, and checks it is given its product identifier and matched
// against the local index exactly as a record of a TCP port is.
func TestAProductFoundOverUDPIsMatchedLikeAnyOther(t *testing.T) {
	product := cpe.ID{Part: cpe.PartApplication, Vendor: "memcached", Product: "memcached"}
	localIndexOf(t, map[cpe.ID][]madeUp{product: {
		{id: udpRecordID, score: 7.5, description: "The cache mishandles a long key."},
	}})
	report := output.Report{Records: []output.Record{{
		Host: "127.0.0.1", IP: "127.0.0.1", Port: 11211, Protocol: output.ProtocolUDP, State: output.StateOpen,
		Service: "memcached", Product: "memcached", Version: "1.6.47", FingerprintID: "memcached-version-udp",
		Reason: output.ReasonUDPResponse,
	}}}
	builtInMatcher(t).annotate(&report)
	rec := report.Records[0]
	if len(rec.CPE) != 1 || rec.CPE[0] != "cpe:2.3:a:memcached:memcached:1.6.47:*:*:*:*:*:*:*" {
		t.Errorf("identifiers = %v, want the product identifier of memcached 1.6.47", rec.CPE)
	}
	if len(rec.Vulnerabilities) != 1 || rec.Vulnerabilities[0].ID != udpRecordID || rec.Vulnerabilities[0].Match != output.MatchVersion {
		t.Errorf("vulnerabilities = %+v, want the one record of the index, matched by version", rec.Vulnerabilities)
	}
}
