package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/packet"
	"github.com/cortextrace/raadmap/internal/scan"
)

// This file runs the whole command with a half-open scan asked for. The
// packets travel a wire that exists only in memory; identification, which
// follows by ordinary connection, uses a real listener on this machine.

// The scripted ports of the wire, beside the one real listener it answers
// SYN-ACK for: two that reset, one that is silent and one a router reports
// unreachable.
const (
	scriptedResetA  = 61001
	scriptedResetB  = 61002
	scriptedSilent  = 61003
	scriptedBlocked = 61004
)

// scriptedPorts is the port expression of the scripted ports.
const scriptedPorts = "61001-61004"

// The wire's own address and the router that reports a port unreachable.
var (
	scriptedLocal  = netip.MustParseAddrPort("127.0.0.1:40000")
	scriptedRouter = netip.MustParseAddr("127.0.0.254")
)

// scriptedWire is a packet transport in memory: it answers each SYN by its
// port and counts what it was sent.
type scriptedWire struct {
	// open is the port answered with a SYN-ACK.
	open    uint16
	deliver func(packet.Reply)

	mu     sync.Mutex
	syns   int
	resets int
}

// opener returns the wire as a machine's transport.
func (w *scriptedWire) opener() transportOpener {
	return func(deliver func(packet.Reply)) (packet.Transport, error) {
		w.deliver = deliver
		return w, nil
	}
}

// Local returns the wire's own address.
func (w *scriptedWire) Local(netip.Addr) (netip.AddrPort, error) { return scriptedLocal, nil }

// Close does nothing: the wire holds no socket.
func (w *scriptedWire) Close() error { return nil }

// SendIP answers nothing: the scans of this wire send TCP alone.
func (w *scriptedWire) SendIP(netip.Addr, uint8, uint8, []byte) error { return nil }

// SendTCP counts the segment and answers a SYN by its port.
func (w *scriptedWire) SendTCP(dst netip.Addr, segment []byte) error {
	syn, _, err := packet.ParseTCP(segment)
	if err != nil {
		return err
	}
	w.mu.Lock()
	if syn.Flags.Has(packet.FlagRST) {
		w.resets++
		w.mu.Unlock()
		return nil
	}
	w.syns++
	w.mu.Unlock()
	back := packet.TCPHeader{SrcPort: syn.DstPort, DstPort: syn.SrcPort, Ack: syn.Seq + 1}
	switch syn.DstPort {
	case w.open:
		back.Flags = packet.FlagSYN | packet.FlagACK
	case scriptedResetA, scriptedResetB:
		back.Flags = packet.FlagRST | packet.FlagACK
	case scriptedBlocked:
		go w.report(dst, segment)
		return nil
	default:
		return nil
	}
	go func() {
		if reply, err := packet.DecodeTCP(dst, back.Marshal(dst, scriptedLocal.Addr()), time.Now()); err == nil {
			w.deliver(reply)
		}
	}()
	return nil
}

// report delivers the ICMP error of a router that will not forward a SYN.
func (w *scriptedWire) report(dst netip.Addr, segment []byte) {
	const prohibited = 13
	message := []byte{packet.ICMPv4Unreachable, prohibited, 0, 0, 0, 0, 0, 0}
	message = append(message, packet.IPv4Header{Protocol: packet.ProtoTCP, Src: scriptedLocal.Addr(), Dst: dst}.Marshal(len(segment))...)
	message = append(message, segment[:8]...)
	if reply, err := packet.DecodeICMPv4(scriptedRouter, message, time.Now()); err == nil {
		w.deliver(reply)
	}
}

// halfOpenRun runs the command on a machine whose packet transport is the
// wire, with a real listener as the one open port, and returns what it
// printed with the wire.
func halfOpenRun(t *testing.T, args ...string) (result, *scriptedWire) {
	t.Helper()
	port := sshServer(t)
	number, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	wire := &scriptedWire{open: uint16(number)}
	m := thisMachine
	m.transport = wire.opener()
	all := append([]string{"-sS", "-Pn", "--timeout", "150ms", "--retries", "1", "-p", port + "," + scriptedPorts}, quick...)
	all = append(all, args...)
	var out, errOut bytes.Buffer
	code := runOn(m, append(all, "127.0.0.1"), strings.NewReader(""), &out, &errOut)
	return result{code: code, stdout: out.String(), stderr: errOut.String()}, wire
}

// stateCounts is how many ports a format says are in each state.
type stateCounts struct{ open, closed, filtered int }

// xmlHalfOpen is what the test reads of the XML document.
type xmlHalfOpen struct {
	ScanInfo struct {
		Type string `xml:"type,attr"`
	} `xml:"scaninfo"`
	Host struct {
		Status struct {
			Reason string `xml:"reason,attr"`
		} `xml:"status"`
		Ports struct {
			Extra []struct {
				State   string `xml:"state,attr"`
				Count   int    `xml:"count,attr"`
				Reasons []struct {
					Reason string `xml:"reason,attr"`
					Count  int    `xml:"count,attr"`
				} `xml:"extrareasons"`
			} `xml:"extraports"`
			Port []struct {
				ID    int `xml:"portid,attr"`
				State struct {
					State  string `xml:"state,attr"`
					Reason string `xml:"reason,attr"`
				} `xml:"state"`
			} `xml:"port"`
		} `xml:"ports"`
	} `xml:"host"`
	Totals struct {
		Open     int `xml:"open,attr"`
		Closed   int `xml:"closed,attr"`
		Filtered int `xml:"filtered,attr"`
	} `xml:"runstats>totals"`
}

// readXML reads the XML document of a run.
func readXML(t *testing.T, path string) xmlHalfOpen {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc xmlHalfOpen
	if err := xml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("the XML document cannot be read: %v", err)
	}
	return doc
}

// doneLine is the line of the readable report that gives the totals.
var doneLine = regexp.MustCompile(`(\d+) open, (\d+) closed, (\d+) filtered`)

// TestHalfOpenScanGivesOneSetOfFiguresInEveryFormat runs -sS through the
// whole command and reads the readable report, the XML document, the JSON
// lines and the line form: each must give the same states and the same
// counts, with the reasons of a half-open scan, and the open port must
// have been identified by the connection that followed.
func TestHalfOpenScanGivesOneSetOfFiguresInEveryFormat(t *testing.T) {
	dir := t.TempDir()
	xmlPath, linesPath, grepPath := filepath.Join(dir, "scan.xml"), filepath.Join(dir, "scan.jsonl"), filepath.Join(dir, "scan.grep")
	htmlPath := filepath.Join(dir, "scan.html")
	got, wire := halfOpenRun(t, "--reason", "--no-vuln", "-oX", xmlPath, "-oJ", linesPath, "-oG", grepPath, "-oH", htmlPath)
	if got.code != exitOK {
		t.Fatalf("exit code %d: %s", got.code, got.stderr)
	}
	want := stateCounts{open: 1, closed: 2, filtered: 2}

	// The readable report.
	wantAll(t, "the readable report", got.stdout,
		"Host is up: a port answered a SYN with a SYN-ACK",
		"open   syn-ack  ssh      OpenSSH 9.9")
	wantAll(t, "the readable report", flat(got.stdout),
		"2 closed tcp ports (reset)", "2 filtered tcp ports (1 admin-prohibited, 1 no-answer)")
	if m := doneLine.FindStringSubmatch(flat(got.stdout)); m == nil ||
		(stateCounts{number(t, m[1]), number(t, m[2]), number(t, m[3])}) != want {
		t.Errorf("the readable report's totals are %v, want %+v", m, want)
	}

	// The XML document.
	doc := readXML(t, xmlPath)
	if doc.ScanInfo.Type != "syn" || doc.Host.Status.Reason != "syn-ack" {
		t.Errorf("the XML names the scan %q and says the host is up by %q, want syn and syn-ack", doc.ScanInfo.Type, doc.Host.Status.Reason)
	}
	if (stateCounts{doc.Totals.Open, doc.Totals.Closed, doc.Totals.Filtered}) != want {
		t.Errorf("the XML totals are %+v, want %+v", doc.Totals, want)
	}
	if len(doc.Host.Ports.Port) != 1 || doc.Host.Ports.Port[0].State.State != "open" || doc.Host.Ports.Port[0].State.Reason != "syn-ack" {
		t.Errorf("the XML lists the ports %+v, want the open one for the reason syn-ack", doc.Host.Ports.Port)
	}
	extra := map[string]string{}
	for _, group := range doc.Host.Ports.Extra {
		var reasons []string
		for _, r := range group.Reasons {
			reasons = append(reasons, fmt.Sprintf("%d %s", r.Count, r.Reason))
		}
		extra[group.State] = fmt.Sprintf("%d: %s", group.Count, strings.Join(reasons, ", "))
	}
	if extra["closed"] != "2: 2 reset" || extra["filtered"] != "2: 1 admin-prohibited, 1 no-response" {
		t.Errorf("the XML counts the ports it does not list as %v, want 2 closed by reset and 2 filtered, one rejected", extra)
	}

	// The JSON lines: one for the port, one for the host.
	raw, err := os.ReadFile(linesPath)
	if err != nil {
		t.Fatal(err)
	}
	ports := portRecords(t, string(raw))
	if len(ports) != 1 || ports[0]["state"] != "open" || ports[0]["reason"] != "syn-ack" || ports[0]["product"] != "OpenSSH" {
		t.Errorf("the JSON lines describe the ports %v, want the open one, identified, for the reason syn-ack", ports)
	}
	var host struct{ Open, Closed, Filtered int }
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.Contains(line, `"record":"host"`) {
			if err := json.Unmarshal([]byte(line), &host); err != nil {
				t.Fatal(err)
			}
		}
	}
	if (stateCounts{host.Open, host.Closed, host.Filtered}) != want {
		t.Errorf("the JSON host line counts %+v, want %+v", host, want)
	}

	// The line form.
	grep, err := os.ReadFile(grepPath)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "the line form", string(grep), "/open/tcp//ssh//", "Ignored State: closed (2)")

	// The HTML report names the half-open scan as the way the TCP ports
	// were tried, not the connection that identified the open one.
	page, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "the HTML report", string(page),
		"A half-open probe to each TCP port: a SYN, and a reset from RaadMap when the port answers with a SYN-ACK")
	if strings.Contains(string(page), "A TCP connection to each TCP port") {
		t.Error("the HTML report says the TCP ports were tried by connection")
	}

	// What went over the wire: the SYNs, one retry for the silent port,
	// and one reset for the one port that answered SYN-ACK.
	wire.mu.Lock()
	defer wire.mu.Unlock()
	if wire.syns != 6 || wire.resets != 1 {
		t.Errorf("the scan sent %d SYN(s) and %d reset(s), want 6 and 1", wire.syns, wire.resets)
	}
}

// TestHalfOpenScanListsEveryStateWithItsReason asks for every port to be
// listed and checks the reason each carries in the readable report.
func TestHalfOpenScanListsEveryStateWithItsReason(t *testing.T) {
	got, _ := halfOpenRun(t, "--reason", "--show-all", "--no-vuln", "--identify=false")
	if got.code != exitOK {
		t.Fatalf("exit code %d: %s", got.code, got.stderr)
	}
	rows := regexp.MustCompile(`(?m)^(\d+)/tcp\s+(\S+)\s+(\S+)`).FindAllStringSubmatch(got.stdout, -1)
	reasons := map[string]string{}
	for _, row := range rows {
		reasons[row[1]] = row[2] + " " + row[3]
	}
	for port, want := range map[int]string{
		scriptedResetA: "closed reset", scriptedResetB: "closed reset",
		scriptedSilent: "filtered no-answer", scriptedBlocked: "filtered admin-prohibited",
	} {
		if got := reasons[strconv.Itoa(port)]; got != want {
			t.Errorf("port %d is listed as %q, want %q", port, got, want)
		}
	}
	if len(rows) != 5 {
		t.Errorf("%d ports are listed, want all 5:\n%s", len(rows), got.stdout)
	}
}

// TestPacketTraceIsPrintedOnStandardError checks both kinds of trace at
// the command: the packets of a half-open scan, and the connection
// attempts of a scan by connection. The report on standard output is
// untouched by either.
func TestPacketTraceIsPrintedOnStandardError(t *testing.T) {
	got, _ := halfOpenRun(t, "--packet-trace", "--no-vuln", "--identify=false")
	if got.code != exitOK {
		t.Fatalf("exit code %d: %s", got.code, got.stderr)
	}
	for _, pattern := range []string{
		`(?m)^\[ +\d+\.\d\ds\] SENT TCP 127\.0\.0\.1:40000 > 127\.0\.0\.1:\d+ SYN seq=\d+ win=65535 mss=1460$`,
		`(?m)^\[ +\d+\.\d\ds\] RCVD TCP 127\.0\.0\.1:\d+ > 127\.0\.0\.1:40000 SYN-ACK seq=0 ack=\d+ win=0$`,
		`(?m)^\[ +\d+\.\d\ds\] SENT TCP 127\.0\.0\.1:40000 > 127\.0\.0\.1:\d+ RST seq=\d+ win=0$`,
		`(?m)^\[ +\d+\.\d\ds\] RCVD TCP 127\.0\.0\.1:61001 > 127\.0\.0\.1:40000 RST-ACK seq=0 ack=\d+ win=0$`,
		`(?m)^\[ +\d+\.\d\ds\] RCVD ICMP 127\.0\.0\.254 > 127\.0\.0\.1 destination unreachable \(type 3, code 13\) about TCP 127\.0\.0\.1:40000 > 127\.0\.0\.1:61004$`,
	} {
		if !regexp.MustCompile(pattern).MatchString(got.stderr) {
			t.Errorf("standard error lacks a line like %s:\n%s", pattern, got.stderr)
		}
	}
	if strings.Contains(got.stdout, "SENT") || strings.Contains(got.stdout, "RCVD") {
		t.Errorf("the trace reached standard output:\n%s", got.stdout)
	}

	closed := closedPort(t)
	byConnection := scanLoopback("", "--packet-trace", "--no-vuln", "-p", closed, "127.0.0.1")
	line := regexp.MustCompile(`(?m)^\[ +\d+\.\d\ds\] CONN TCP 127\.0\.0\.1:` + closed + `: closed \(refused\) after \S+$`)
	if byConnection.code != exitOK || !line.MatchString(byConnection.stderr) {
		t.Errorf("a scan by connection traced (code %d):\n%s", byConnection.code, byConnection.stderr)
	}
	plain := scanLoopback("", "--no-vuln", "-p", closed, "127.0.0.1")
	if strings.Contains(plain.stderr, "CONN") {
		t.Errorf("a scan that asked for no trace printed one:\n%s", plain.stderr)
	}
}

// refusedTransport is the transport of a machine on which this program may
// not open raw sockets.
func refusedTransport(func(packet.Reply)) (packet.Transport, error) {
	return nil, fmt.Errorf("%w (socket: operation not permitted)", packet.ErrPermission)
}

// TestHalfOpenScanWithoutTheRightSendsNothingAndWritesNothing runs -sS on
// a machine that refuses the sockets: the command must stop with the
// message that says what is needed, print no report, create no results
// file, and connect to nothing. It must not scan by connection instead:
// the listener it was pointed at sees no connection at all.
func TestHalfOpenScanWithoutTheRightSendsNothingAndWritesNothing(t *testing.T) {
	port, connections := countingServer(t)
	path := filepath.Join(t.TempDir(), "scan.xml")
	m := thisMachine
	m.transport = refusedTransport
	var out, errOut bytes.Buffer
	code := runOn(m, []string{"-sS", "-p", port, "-oX", path, "127.0.0.1"}, strings.NewReader(""), &out, &errOut)
	if code != exitError {
		t.Errorf("exit code %d, want %d", code, exitError)
	}
	wantAll(t, "standard error", errOut.String(),
		"raadmap: a half-open scan (-sS)", "sockets this program may not open", packet.PermissionHelp(), "Nothing was sent", "-sT")
	if out.Len() != 0 {
		t.Errorf("a report was printed:\n%s", out.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the results file was created (%v)", err)
	}
	if n := connections(); n != 0 {
		t.Errorf("the scan fell back to %d connection(s); it must make none", n)
	}
}

// TestEveryPacketOptionWithoutTheRightSendsNothing is the rule of
// TestHalfOpenScanWithoutTheRightSendsNothingAndWritesNothing for every
// other option that builds its own packets: on a machine that refuses the
// sockets, each stops before anything is sent, names itself in the
// refusal, prints no report and makes no connection in its place.
func TestEveryPacketOptionWithoutTheRightSendsNothing(t *testing.T) {
	port, connections := countingServer(t)
	for _, c := range []struct {
		args []string
		name string
	}{
		{[]string{"-sA", "-p", port}, "an ACK scan (-sA)"},
		{[]string{"-sW", "-p", port}, "a window scan (-sW)"},
		{[]string{"-sM", "-p", port}, "a FIN-ACK scan (-sM)"},
		{[]string{"-sY", "-p", "9"}, "an SCTP INIT scan (-sY)"},
		{[]string{"-sO", "-p", "6"}, "an IP protocol scan (-sO)"},
		{[]string{"-PA" + port, "-p", port}, "host discovery by ACK (-PA)"},
		{[]string{"-PY", "-p", port}, "host discovery by SCTP INIT (-PY)"},
		{[]string{"-PS" + port, "-PE", "-p", port}, "host discovery by echo request (-PE)"},
		{[]string{"-PP", "-p", port}, "host discovery by timestamp request (-PP)"},
		{[]string{"-PM", "-p", port}, "host discovery by address mask request (-PM)"},
		{[]string{"--traceroute", "-p", port}, "a route trace (--traceroute)"},
	} {
		m := thisMachine
		m.transport = refusedTransport
		var out, errOut bytes.Buffer
		args := append(slices.Clone(c.args), "127.0.0.1")
		if code := runOn(m, args, strings.NewReader(""), &out, &errOut); code != exitError {
			t.Errorf("%v: exit code %d, want %d (%s)", c.args, code, exitError, errOut.String())
			continue
		}
		wantAll(t, fmt.Sprint(c.args), errOut.String(), c.name, "sockets this program may not open", "Nothing was sent")
		// Nothing that needs no privileges asks what these ask, so no
		// scan is offered in their place.
		if strings.Contains(errOut.String(), "-sT") {
			t.Errorf("%v: the refusal offers a scan by connection in its place: %s", c.args, errOut.String())
		}
		if out.Len() != 0 {
			t.Errorf("%v: a report was printed:\n%s", c.args, out.String())
		}
	}
	if n := connections(); n != 0 {
		t.Errorf("the scans fell back to %d connection(s); they must make none", n)
	}
}

// TestHalfOpenScanOnThisMachineWithoutTheRight is the same rule with
// nothing scripted: where the tests have no right to open raw sockets,
// which is the ordinary case, the real command refuses in the same words.
// Where they have the right the test is skipped, and the scan of this
// machine through real sockets is tested in internal/scan.
func TestHalfOpenScanOnThisMachineWithoutTheRight(t *testing.T) {
	if transport, err := packet.Open(func(packet.Reply) {}); err == nil {
		transport.Close()
		t.Skip("this run may open raw sockets, so the refusal cannot be shown")
	}
	port, connections := countingServer(t)
	got := raadmap("", "-sS", "-p", port, "127.0.0.1")
	if got.code != exitError || got.stdout != "" {
		t.Errorf("code %d, standard output %q; want a refusal and no report", got.code, got.stdout)
	}
	wantAll(t, "standard error", got.stderr, "a half-open scan (-sS)", packet.PermissionHelp(), "Nothing was sent")
	if n := connections(); n != 0 {
		t.Errorf("the scan fell back to %d connection(s); it must make none", n)
	}
}

// countingServer starts a loopback listener and returns its port with a
// function that reports how many connections it has accepted.
func countingServer(t *testing.T) (port string, connections func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), func() int { return int(accepted.Load()) }
}

// TestDiscoveryNamedByNoOneSendsPacketsWhereItMay holds the choice of the
// default methods of host discovery to its rule: a run that named none
// and may send packets of its own making uses the SYN to each discovery
// port, the echo request, the ACK to port 80 and the timestamp request for
// a target on no attached network; without the right, for a loopback target alone, or
// when the operator named a method, it keeps its connections.
func TestDiscoveryNamedByNoOneSendsPacketsWhereItMay(t *testing.T) {
	allowed := (&scriptedWire{}).opener()
	refused := func(func(packet.Reply)) (packet.Transport, error) { return nil, packet.ErrPermission }
	for _, c := range []struct {
		name    string
		args    []string
		open    transportOpener
		packets bool
	}{
		{"the right, a target elsewhere", []string{"192.0.2.7"}, allowed, true},
		{"no right", []string{"192.0.2.7"}, refused, false},
		{"a loopback target alone", []string{"127.0.0.1"}, allowed, false},
		{"a method named", []string{"-PS22", "192.0.2.7"}, allowed, false},
		{"discovery ports named", []string{"--discovery-ports", "22", "192.0.2.7"}, allowed, false},
		{"--unprivileged", []string{"--unprivileged", "192.0.2.7"}, allowed, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := plan(t, c.args...)
			choosePacketDiscovery(p, nil, c.open)
			got := len(p.Scan.Probes) > 0
			if got != c.packets {
				t.Fatalf("probes %+v, discovery ports %v; want the packet default: %v", p.Scan.Probes, p.Scan.DiscoveryPorts, c.packets)
			}
			if c.packets && !slices.Equal(p.Scan.DiscoveryPorts, scan.DefaultDiscoveryPorts()) {
				t.Errorf("discovery ports %v, want a SYN to each of %v", p.Scan.DiscoveryPorts, scan.DefaultDiscoveryPorts())
			}
		})
	}
}
