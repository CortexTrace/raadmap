//go:build unix

package main

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file stops a real scan with a real interrupt and continues it. The
// scan runs as a process of its own (a copy of the tests started as the
// program), against this machine's loopback addresses and nothing else.

// countingGreeter starts a loopback listener that greets like an SSH
// server, and returns its port and the count of connections it accepted.
func countingGreeter(t *testing.T) (port string, accepted *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted = new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
			c.Close()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), accepted
}

// secondLoopbackHost is a second address of this machine that a scan can
// be given beside 127.0.0.1. Linux answers for the whole of 127.0.0.0/8;
// the other systems hold 127.0.0.1 alone, and the IPv6 loopback address.
func secondLoopbackHost(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "linux" {
		return "127.0.0.2"
	}
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("this machine has no second loopback address to scan (%v)", err)
	}
	ln.Close()
	return "::1"
}

// startProgram starts the program as a process of its own, in dir, and
// returns it with a reader of what it prints on standard error.
func startProgram(t *testing.T, dir string, args ...string) (*exec.Cmd, *bufio.Reader) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), asProgramEnv+"=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd, bufio.NewReader(stderr)
}

// interruptAfter reads what the program prints until a line holds marker,
// then interrupts the program as Ctrl-C does, waits for it to end and
// returns everything it printed on standard error and its exit status.
func interruptAfter(t *testing.T, cmd *exec.Cmd, stderr *bufio.Reader, marker string) (printed string, status int) {
	t.Helper()
	var all strings.Builder
	signalled := false
	for {
		line, err := stderr.ReadString('\n')
		all.WriteString(line)
		if !signalled && strings.Contains(line, marker) {
			if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
				t.Fatal(err)
			}
			signalled = true
		}
		if err != nil {
			break
		}
	}
	err := cmd.Wait()
	if !signalled {
		t.Fatalf("the scan ended before it printed %q, so it was never interrupted:\n%s", marker, all.String())
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return all.String(), exit.ExitCode()
	}
	return all.String(), 0
}

// readBack reads the JSON lines of a scan from a file.
func readBack(t *testing.T, path string) *output.Earlier {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	earlier, err := output.ReadJSONLines(f)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return earlier
}

// hostLineOf returns the host line of an address.
func hostLineOf(t *testing.T, earlier *output.Earlier, ip string) output.Host {
	t.Helper()
	for _, h := range earlier.Hosts {
		if h.IP == ip {
			return h
		}
	}
	t.Fatalf("no host line for %s among %+v", ip, earlier.Hosts)
	return output.Host{}
}

// outcomes lists what a scan reports of its ports and hosts in a form two
// runs can be compared by: each port with its state and service, and each
// host with its counts.
func outcomes(earlier *output.Earlier) []string {
	var out []string
	for _, r := range earlier.Records {
		out = append(out, strings.Join([]string{"port", r.IP, strconv.Itoa(r.Port), r.State, r.Service, r.Product, r.Version}, " "))
	}
	for _, h := range earlier.Hosts {
		out = append(out, strings.Join([]string{"host", h.IP, strconv.FormatBool(h.Up), strconv.Itoa(h.Open), strconv.Itoa(h.Closed), strconv.Itoa(h.Filtered), strconv.FormatBool(h.Unfinished)}, " "))
	}
	return out
}

// TestAScanStoppedByAnInterruptIsContinued runs a scan of two loopback
// addresses as a process of its own, interrupts it while it is at work on
// the second, and continues it with --resume. The first address must
// be taken from the file and sent nothing more; the second must be
// scanned; and the results, in every format, must be those of a scan that
// was never stopped.
func TestAScanStoppedByAnInterruptIsContinued(t *testing.T) {
	second := secondLoopbackHost(t)
	for name, extra := range map[string][]string{
		"results written at the end":    nil,
		"JSON lines written as it runs": {"--no-vuln"},
	} {
		t.Run(name, func(t *testing.T) {
			open, accepted := countingGreeter(t)
			dir := t.TempDir()
			// One host at a time, at a pace that leaves time to
			// interrupt the second one: 40 closed ports at 20 a second.
			args := append([]string{"-Pn", "-n", "-d", "--greeting-wait", "500ms", "--probe-timeout", "1s",
				"--rate", "20", "--host-group", "1", "-p", open + ",1-40",
				"-oJ", "scan.jsonl", "-oN", "scan.txt", "-oX", "scan.xml", "-oG", "scan.grep"}, extra...)
			args = append(args, "127.0.0.1", second)

			cmd, stderr := startProgram(t, dir, args...)
			// The interrupt comes while the second address is being
			// scanned: its fifth port has just been tried.
			printed, status := interruptAfter(t, cmd, stderr, second+" port 5: ")
			if status != exitError || !strings.Contains(printed, "the scan was stopped before it finished") {
				t.Fatalf("the interrupted scan exited %d and said:\n%s", status, printed)
			}
			file := filepath.Join(dir, "scan.jsonl")
			stopped := readBack(t, file)
			first := hostLineOf(t, stopped, "127.0.0.1")
			if first.Unfinished || first.Open < 1 {
				t.Fatalf("the address the scan was done with: %+v", first)
			}
			if !hostLineOf(t, stopped, second).Unfinished {
				t.Fatalf("the address the scan was stopped on is not marked unfinished: %+v", hostLineOf(t, stopped, second))
			}
			connectionsBefore := accepted.Load()

			t.Chdir(dir)
			continued := raadmap("", "--resume", "scan.jsonl", "--rate", "500")
			if continued.code != exitOK {
				t.Fatalf("the continued scan exited %d: %s", continued.code, continued.stderr)
			}
			if got := accepted.Load(); got != connectionsBefore {
				t.Errorf("the address taken from the file was sent %d more connection(s)", got-connectionsBefore)
			}
			whole := readBack(t, file)
			if got := hostLineOf(t, whole, "127.0.0.1"); !sameHost(got, first) {
				t.Errorf("the address taken from the file changed:\n got %+v\nwant %+v", got, first)
			}
			for _, h := range whole.Hosts {
				if h.Unfinished {
					t.Errorf("%s is still unfinished after the scan was continued", h.IP)
				}
			}
			if h := hostLineOf(t, whole, second); h.Closed+h.Filtered+h.Open != 41 {
				t.Errorf("the address scanned now: %+v, want every one of its 41 ports settled", h)
			}
			if strings.Contains(strings.Join(whole.Run.Args, " "), "--resume") {
				t.Errorf("the continued scan records %q; it must record the command line of the scan, so that it can be continued again", whole.Run.Args)
			}

			// A scan that was never stopped gives the same results.
			fresh := t.TempDir()
			t.Chdir(fresh)
			if never := raadmap("", append(args, "--rate", "500")...); never.code != exitOK {
				t.Fatalf("the uninterrupted scan exited %d: %s", never.code, never.stderr)
			}
			want, got := outcomes(readBack(t, filepath.Join(fresh, "scan.jsonl"))), outcomes(whole)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("the continued scan differs from one that was never stopped:\n got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			everyFormatIsWhole(t, dir, fresh, second, open)
		})
	}
}

// sameHost reports whether two host lines say the same, the product
// identifiers of the operating system aside: those are added by matching,
// which a continued scan does afresh.
func sameHost(a, b output.Host) bool {
	a.OSCPE, b.OSCPE = nil, nil
	return a.IP == b.IP && a.Up == b.Up && a.LatencyMS == b.LatencyMS && a.Open == b.Open && a.Closed == b.Closed &&
		a.Filtered == b.Filtered && a.Unfinished == b.Unfinished && strings.Join(a.OS, ",") == strings.Join(b.OS, ",")
}

// everyFormatIsWhole checks that the readable report, the XML document and
// the line form of a continued scan (in dir) hold both addresses and count
// what the same formats of a scan that was never stopped (in fresh) count.
func everyFormatIsWhole(t *testing.T, dir, fresh, second, open string) {
	t.Helper()
	text := readFile(t, filepath.Join(dir, "scan.txt"))
	wantAll(t, "the readable report of the continued scan", text,
		"Scan report for 127.0.0.1", "Scan report for "+second, open+"/tcp", "This report continues a scan that was stopped")
	if strings.Contains(text, "Unfinished:") {
		t.Error("the readable report of the continued scan still calls an address unfinished")
	}
	if got, want := totalsLine(t, text), totalsLine(t, readFile(t, filepath.Join(fresh, "scan.txt"))); got != want {
		t.Errorf("the totals of the readable report:\n got %s\nwant %s", got, want)
	}
	var document struct {
		Hosts []struct {
			Detail struct {
				Open       int  `xml:"open,attr"`
				Closed     int  `xml:"closed,attr"`
				Filtered   int  `xml:"filtered,attr"`
				Unfinished bool `xml:"unfinished,attr"`
			} `xml:"hostdetail"`
		} `xml:"host"`
	}
	var never = document
	if err := xml.Unmarshal([]byte(readFile(t, filepath.Join(dir, "scan.xml"))), &document); err != nil {
		t.Fatalf("the XML document of the continued scan does not parse: %v", err)
	}
	if err := xml.Unmarshal([]byte(readFile(t, filepath.Join(fresh, "scan.xml"))), &never); err != nil {
		t.Fatal(err)
	}
	if len(document.Hosts) != 2 || len(never.Hosts) != 2 {
		t.Fatalf("the XML documents hold %d and %d hosts, want 2 each", len(document.Hosts), len(never.Hosts))
	}
	for i := range document.Hosts {
		if document.Hosts[i].Detail != never.Hosts[i].Detail {
			t.Errorf("host %d of the XML document: %+v, and %+v in a scan that was never stopped", i, document.Hosts[i].Detail, never.Hosts[i].Detail)
		}
	}
	grep := readFile(t, filepath.Join(dir, "scan.grep"))
	wantAll(t, "the line form of the continued scan", grep, "Host: 127.0.0.1", "Host: "+second, open+"/open/tcp")
}

// totalsLine returns the line of a readable report that gives its totals.
func totalsLine(t *testing.T, text string) string {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "RaadMap done:") {
			return line
		}
	}
	t.Fatalf("the report has no line of totals:\n%s", text)
	return ""
}

// TestAScanKilledOutrightLeavesAFileThatCanBeContinued kills a scan that
// writes its JSON lines as it runs, with no chance to close its files, and
// checks that what it left is still continued: some port lines are there,
// no host line is, and so the address is scanned again and each of its
// ports is reported once.
func TestAScanKilledOutrightLeavesAFileThatCanBeContinued(t *testing.T) {
	open, _ := countingGreeter(t)
	dir := t.TempDir()
	const ports = 61
	args := []string{"-Pn", "-n", "--no-vuln", "--identify=false", "--show-closed", "--rate", "20", "-p", open + ",1-60", "-oJ", "scan.jsonl", "127.0.0.1"}
	cmd, _ := startProgram(t, dir, args...)
	// Each port's line is written as the port is settled. Kill the scan
	// once a few are in the file, long before it reaches the last.
	file := filepath.Join(dir, "scan.jsonl")
	deadline := time.Now().Add(10 * time.Second)
	for {
		raw, _ := os.ReadFile(file)
		if bytes.Count(raw, []byte(`"state":"closed"`)) >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no port line reached the file")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	killed := readBack(t, file)
	if len(killed.Hosts) != 0 || len(killed.Records) < 3 || len(killed.Records) >= ports {
		t.Fatalf("the killed scan left %d host line(s) and %d port line(s), want no host line and a few ports", len(killed.Hosts), len(killed.Records))
	}
	t.Chdir(dir)
	if continued := raadmap("", "--resume", "scan.jsonl", "--rate", "1000"); continued.code != exitOK {
		t.Fatalf("the continued scan exited %d: %s", continued.code, continued.stderr)
	}
	whole := readBack(t, file)
	if h := hostLineOf(t, whole, "127.0.0.1"); h.Unfinished || h.Open+h.Closed+h.Filtered != ports {
		t.Errorf("the address after the scan was continued: %+v", h)
	}
	if len(whole.Records) != ports {
		t.Errorf("%d port lines after the scan was continued, want each of the %d ports once", len(whole.Records), ports)
	}
}
