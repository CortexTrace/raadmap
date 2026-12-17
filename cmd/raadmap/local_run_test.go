package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/scan"
)

// The tests in this file run the whole command on a scripted machine: the
// plan, the preparation, the search for IPv6 devices, the scan and the
// report, through execute, as a real run goes. The tests of
// local_ipv6_test.go call the steps before the scan one by one, and so
// cannot tell whether execute calls them, with what, or in which order;
// these can.
//
// Nothing reaches a network. The finder is scripted (discover.NewScripted),
// and wholeRun adds the two options that keep the scan itself off the
// network: one discovery pass, which is the echo request or the datagram of
// the scripted finder and never a connection attempt, and no reverse
// lookup.

// offTheNetwork are the options wholeRun adds to every command line.
var offTheNetwork = []string{"-n", "--discovery-passes", "1"}

// scriptedResult is what one whole run on a scripted machine left behind.
type scriptedResult struct {
	// run holds the wire of the finder the command made.
	run *scriptedRun
	// err is what execute returned.
	err error
	// stdout and stderr are what the run printed.
	stdout, stderr string
	// took is how long execute ran.
	took time.Duration
}

// wholeRun plans a command line on a machine attached to networks and runs
// it through execute with a finder that follows the script.
func wholeRun(ctx context.Context, t *testing.T, networks []discover.Network, script discover.Script, args ...string) scriptedResult {
	t.Helper()
	if !discover.TableSupported() {
		t.Skip("RaadMap cannot read the neighbour table of this system, so it refuses local network discovery here")
	}
	args = append(slices.Clone(args), offTheNetwork...)
	opts, err := cli.Parse(args)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	plan, err := cli.Build(context.Background(), opts, cli.Env{Networks: func() ([]discover.Network, error) { return networks, nil }})
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	if local := plan.Scan.Local; !local.SkipConnections || local.Passes != 1 || plan.Scan.Reverse != scan.ReverseOff {
		t.Fatalf("%v: this run would open connections of its own (%+v, reverse lookups %v), which a test on a scripted machine must not",
			args, local, plan.Scan.Reverse)
	}
	result := scriptedResult{run: &scriptedRun{plan: plan}}
	var out, errOut bytes.Buffer
	started := time.Now()
	result.err = execute(ctx, plan, args, stdio{out: &out, err: &errOut}, makerOf(result.run, script), nil, nil)
	result.took = time.Since(started)
	result.stdout, result.stderr = out.String(), errOut.String()
	return result
}

// readFile returns what a run wrote to one of its output files.
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// hostOf returns the host line of an address, failing the test when the
// JSON lines hold none.
func hostOf(t *testing.T, hosts []output.Host, address string) output.Host {
	t.Helper()
	for _, host := range hosts {
		if host.IP == address {
			return host
		}
	}
	t.Fatalf("no host line for %s among %d", address, len(hosts))
	return output.Host{}
}

// TestAWholeDiscoveryReportsTheIPv6DevicesItFound guards the command's own
// call of the search for IPv6 devices. Take the call out of execute, or
// hand it no finder, and no all-nodes group is asked and no IPv6 device
// reaches any form of the report.
func TestAWholeDiscoveryReportsTheIPv6DevicesItFound(t *testing.T) {
	dir := t.TempDir()
	lines, records := filepath.Join(dir, "devices.grep"), filepath.Join(dir, "devices.jsonl")
	got := wholeRun(context.Background(), t, siteNetworks(), answering(), "--local-network", "-oG", lines, "-oJ", records)
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.stderr)
	}
	if asked, want := got.run.wire.Groups(), addrsOf("ff02::1%en0"); !slices.Equal(asked, want) {
		t.Fatalf("all-nodes requests = %v, want %v: the run never looked for IPv6 devices", asked, want)
	}

	wantAll(t, "the readable report", got.stdout,
		"Scan report for fe80::1%en0\nHost is up", "Scan report for fd00:db8::8\nHost is up",
		"Found by: multicast (interface en0)", "Scan report for fe80::7%en0\nHost did not answer.",
		"Found by: neighbour-cache (interface en0)", "Devices on the local network",
		"3 devices listed; 2 answered during the scan", "8 addresses scanned (2 up), no port scanned.")

	wantAll(t, "the line form", readFile(t, lines),
		"Host: fe80::1%en0 ()\tStatus: Up\n", "Host: fe80::1%en0 ()\tFound By: multicast\n",
		"Host: fd00:db8::8 ()\tStatus: Up\n", "Host: fd00:db8::8 ()\tFound By: multicast\n",
		"Host: fe80::7%en0 ()\tStatus: Down\n",
		"Host: fe80::7%en0 ()\tHardware Address: 00:00:5e:00:53:01 ()\tFound By: neighbour-cache\n")

	hosts := hostLines(t, readFile(t, records))
	for _, address := range []string{"fe80::1%en0", "fd00:db8::8"} {
		host := hostOf(t, hosts, address)
		if n := host.Neighbour; !host.Up || n == nil || n.Interface != "en0" || !slices.Equal(n.Methods, []string{output.MethodMulticast}) {
			t.Errorf("the JSON line of %s = %+v with %+v, want it up and found by the all-nodes request on en0", address, host, n)
		}
	}
	known := hostOf(t, hosts, "fe80::7%en0")
	if n := known.Neighbour; known.Up || n == nil || !slices.Equal(n.Methods, []string{output.MethodNeighbourCache}) {
		t.Errorf("the JSON line of fe80::7%%en0 = %+v with %+v, want a device known from the neighbour table alone", known, n)
	}
}

// TestAOnePassDiscoverySaysOnlyWhatItTried checks the messages of a
// discovery of one pass. Its one pass is an echo request or a datagram; the
// connection attempt of a local network discovery belongs to the second
// pass, which this run does not make. So neither the message at the start
// nor the line for a host that is down may name a connection.
func TestAOnePassDiscoverySaysOnlyWhatItTried(t *testing.T) {
	got := wholeRun(context.Background(), t, siteNetworks(), answering(), "--local-network", "-v")
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.stderr)
	}
	const tried = "the neighbour table, an echo request or a datagram, on attached networks"
	wantAll(t, "what the run said while it ran", got.stderr,
		"Host discovery tries "+tried+"; a host that answers none of it is not scanned.",
		"Host 192.168.1.1 is down: no answer to "+tried+"\n")
	if strings.Contains(got.stderr, "a connection to") {
		t.Errorf("a discovery of one pass, which makes no connection, spoke of one:\n%s", got.stderr)
	}
}

// The run whose timing shows which rate limit the all-nodes request waited
// on.
const (
	// slowRate is the rate of that run, in turns a second.
	slowRate = 2
	// slowTurn is the time between two turns at that rate.
	slowTurn = time.Second / slowRate
)

// oneAddressNetworks is a machine whose sweep covers one address and no
// more: the block of its network holds this machine and one other device.
// Its interface has the link-local IPv6 network the all-nodes request needs.
func oneAddressNetworks() []discover.Network {
	return []discover.Network{
		{Interface: "en0", Prefix: netip.MustParsePrefix("192.168.1.0/30"), Local: netip.MustParseAddr("192.168.1.2")},
		{Interface: "en0", Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::2%en0")},
	}
}

// TestTheAllNodesRequestTakesATurnOfTheScansOwnRateLimit guards what
// execute hands the search as its pace: the rate limit of the scan itself,
// and nothing weaker.
//
// The run sends two things: the all-nodes request and, in the scan, one echo
// request to the one address of the sweep. At two turns a second the first
// thing sent goes at once and the second half a second later. So the run
// lasts half a second only when the all-nodes request took the first turn
// of the limiter the scan then waits on. Hand the search no pace, or a pace
// of its own, and the echo request has the first turn and the run is over
// in a few milliseconds. A slow machine can only make the run longer, so
// the test cannot fail for the pace being kept.
func TestTheAllNodesRequestTakesATurnOfTheScansOwnRateLimit(t *testing.T) {
	script := discover.Script{AllNodes: addrsOf("fe80::1%en0")}
	got := wholeRun(context.Background(), t, oneAddressNetworks(), script, "--local-network", "-q", "--rate", strconv.Itoa(slowRate))
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.stderr)
	}
	if asked, sent := got.run.wire.Groups(), got.run.wire.Sent(); !slices.Equal(asked, addrsOf("ff02::1%en0")) || !slices.Equal(sent, addrsOf("192.168.1.1")) {
		t.Fatalf("the run asked %v and sent to %v; the timing below is of one all-nodes request and one echo request", asked, sent)
	}
	if got.took < slowTurn {
		t.Errorf("the run took %s; its second sending waits %s when the all-nodes request took the first turn of the scan's rate limit",
			got.took.Round(time.Millisecond), slowTurn)
	}
}

// TestARunStoppedBeforeItsTurnSendsNoAllNodesRequest guards the order: the
// wait for the rate limit comes before the request, so a run that is
// stopped while it waits sends nothing. A request sent with no wait would
// go out all the same.
func TestARunStoppedBeforeItsTurnSendsNoAllNodesRequest(t *testing.T) {
	stopped, stop := context.WithCancel(context.Background())
	stop()
	got := wholeRun(stopped, t, siteNetworks(), answering(), "--local-network", "-q")
	if !errors.Is(got.err, errStopped) {
		t.Fatalf("err = %v, want the run reported as stopped", got.err)
	}
	if asked, sent := got.run.wire.Groups(), got.run.wire.Sent(); len(asked)+len(sent) != 0 {
		t.Errorf("a run stopped before its turn in the rate limit asked %v and sent to %v", asked, sent)
	}
}

// TestRowsOfTheNeighbourTableThatCouldNotBeReadAreNotedByDefault runs the
// whole command on a machine whose neighbour table has two rows RaadMap
// cannot read. A device in such a row can be missed, so the operator is
// told how many there were in a note, once, without asking to hear more
// (-v). Only -q silences it, and a table read whole has nothing to note.
// What the report itself says of those rows is the business of
// TestTheReportItselfSaysTheTableWasNotReadWhole.
func TestRowsOfTheNeighbourTableThatCouldNotBeReadAreNotedByDefault(t *testing.T) {
	const note = "Note: At least 2 row(s) of the neighbour table are in a form RaadMap could not read and were passed over"
	faulty := answering()
	faulty.UnreadRows = 2
	for _, c := range []struct {
		what   string
		script discover.Script
		args   []string
		notes  int
	}{
		{"by default", faulty, []string{"--local-network"}, 1},
		{"asked to say more", faulty, []string{"--local-network", "-v"}, 1},
		{"asked for silence", faulty, []string{"--local-network", "-q"}, 0},
		{"a table read whole", answering(), []string{"--local-network"}, 0},
	} {
		got := wholeRun(context.Background(), t, siteNetworks(), c.script, c.args...)
		if got.err != nil {
			t.Errorf("%s: %v", c.what, got.err)
			continue
		}
		if notes := strings.Count(got.stderr, note); notes != c.notes {
			t.Errorf("%s: the rows passed over are noted %d time(s), want %d:\n%s", c.what, notes, c.notes, got.stderr)
		}
	}
}

// reportFiles are the files a whole run is asked to write, one in each
// format. The readable report is among them because -q leaves it off
// standard output once a file is named.
type reportFiles struct {
	text, jsonLines, xml, lineForm string
}

// newReportFiles names the files in a directory of the test's own.
func newReportFiles(t *testing.T) reportFiles {
	t.Helper()
	dir := t.TempDir()
	return reportFiles{
		text:      filepath.Join(dir, "run.txt"),
		jsonLines: filepath.Join(dir, "run.jsonl"),
		xml:       filepath.Join(dir, "run.xml"),
		lineForm:  filepath.Join(dir, "run.grep"),
	}
}

// options returns the output options that name the files.
func (f reportFiles) options() []string {
	return []string{"-oN", f.text, "-oJ", f.jsonLines, "-oX", f.xml, "-oG", f.lineForm}
}

// TestTheReportItselfSaysTheTableWasNotReadWhole runs the whole command on
// machines whose neighbour table is read in part and not at all. The note
// on standard error is gone when the scan ends, so each form of the report
// that carries notes must say it too: someone who is handed only a file
// has nothing else to learn from that a device may have been missed.
//
//   - The readable report says it in a closing note.
//   - The JSON lines carry a line of the run with "record":"caveat".
//   - The XML document carries a raad:caveat element.
//   - The line form carries no notes and says nothing: every line of it
//     stays a host's, which is what its readers count on.
//
// A table read whole leaves no caveat anywhere, and -q, which silences the
// screen, takes nothing out of the report.
func TestTheReportItselfSaysTheTableWasNotReadWhole(t *testing.T) {
	// How the closing note of the readable report and the XML element
	// begin, for each of the two caveats.
	const (
		rowsNote      = "Note: At least 2 row(s) of the neighbour table are in a form RaadMap could not read"
		rowsElement   = `<raad:caveat kind="neighbour-table-partial" unread_rows="2" text="At least 2 row(s) of the neighbour table`
		unreadNote    = "Note: The neighbour table could not be read, so devices are found by their answers alone"
		unreadElement = `<raad:caveat kind="neighbour-table-unread" reason="no table on this scripted machine" text="The neighbour table could not be read`
	)
	faulty := answering()
	faulty.UnreadRows = 2
	rows, unread := output.NeighbourTablePartial(2), output.NeighbourTableUnread(errNoTable.Error())
	sweep := []string{"--local-network"}
	for _, c := range []struct {
		what   string
		script discover.Script
		args   []string
		// want is the one caveat the report must carry; nil for none.
		want *output.Caveat
		// note is how the closing note of the readable report begins.
		note string
		// element is how the XML element begins.
		element string
	}{
		{"rows passed over", faulty, sweep, &rows, rowsNote, rowsElement},
		// With --no-vuln the JSON lines are written port by port while the
		// scan runs, and the caveat when it ends.
		{"rows passed over, results streamed", faulty, []string{"--local-network", "--no-vuln"}, &rows, rowsNote, rowsElement},
		{"rows passed over, asked for silence", faulty, []string{"--local-network", "-q"}, &rows, rowsNote, rowsElement},
		{"a table that could not be read", unreadable(), echoOnly, &unread, unreadNote, unreadElement},
		{"a table read whole", answering(), sweep, nil, "", ""},
		{"a table read whole, by a run that could do without it", answering(), echoOnly, nil, "", ""},
	} {
		files := newReportFiles(t)
		got := wholeRun(context.Background(), t, siteNetworks(), c.script, append(slices.Clone(c.args), files.options()...)...)
		if got.err != nil {
			t.Errorf("%s: %v\n%s", c.what, got.err, got.stderr)
			continue
		}
		text, jsonLines := readFile(t, files.text), readFile(t, files.jsonLines)
		xml, lineForm := readFile(t, files.xml), readFile(t, files.lineForm)
		caveats := caveatLines(t, jsonLines)

		for _, line := range strings.Split(strings.TrimSpace(lineForm), "\n") {
			if !strings.HasPrefix(line, "Host: ") && !strings.HasPrefix(line, "# ") {
				t.Errorf("%s: the line form holds a line that is neither a host's nor a comment: %q", c.what, line)
			}
		}
		if strings.Contains(lineForm, "neighbour table") || strings.Contains(lineForm, "caveat") {
			t.Errorf("%s: the line form carries no notes, yet it speaks of the neighbour table:\n%s", c.what, lineForm)
		}

		if c.want == nil {
			if len(caveats) != 0 || strings.Contains(xml, "raad:caveat") || strings.Contains(text, "neighbour table could not") || strings.Contains(text, "passed over") {
				t.Errorf("%s: the report holds a caveat (JSON lines: %+v)\n%s\n%s", c.what, caveats, text, xml)
			}
			continue
		}
		if notes := strings.Count(flat(text), c.note); notes != 1 {
			t.Errorf("%s: the readable report holds the closing note %q %d time(s), want once:\n%s", c.what, c.note, notes, text)
		}
		if len(caveats) != 1 || caveats[0] != *c.want {
			t.Errorf("%s: the caveats of the JSON lines = %+v, want %+v", c.what, caveats, *c.want)
		}
		if last := lastLine(jsonLines); !strings.HasPrefix(last, `{"record":"caveat"`) {
			t.Errorf("%s: the caveat should close the JSON lines, after the hosts; the last line is %q", c.what, last)
		}
		if elements := strings.Count(xml, "<raad:caveat "); elements != 1 || !strings.Contains(xml, c.element) {
			t.Errorf("%s: the XML holds %d caveat element(s), want one that begins %q:\n%s", c.what, elements, c.element, xml)
		}
	}
}

// TestACaveatIsSaidOnceOnStandardError runs the whole command with the JSON
// lines on standard output, so the readable report is printed nowhere. The
// closing remarks then repeat that report's closing notes on standard error
// so they are not lost. A caveat is not lost: it was printed there as a
// note the moment it arose, and it is in the JSON lines. So it is said once
// on standard error, not once as it arose and again at the end.
func TestACaveatIsSaidOnceOnStandardError(t *testing.T) {
	args := append(slices.Clone(echoOnly), "-oJ", "-")
	got := wholeRun(context.Background(), t, siteNetworks(), unreadable(), args...)
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.stderr)
	}
	if said := strings.Count(got.stderr, "The neighbour table could not be read"); said != 1 {
		t.Errorf("standard error speaks of the table that could not be read %d time(s), want once:\n%s", said, got.stderr)
	}
	if !strings.Contains(got.stderr, "Note: Vulnerabilities were not matched") {
		t.Fatalf("the closing notes of the readable report were not repeated on standard error, so this test shows nothing:\n%s", got.stderr)
	}
	want := output.NeighbourTableUnread(errNoTable.Error())
	if caveats := caveatLines(t, got.stdout); len(caveats) != 1 || caveats[0] != want {
		t.Errorf("the caveats of the JSON lines on standard output = %+v, want %+v", caveats, want)
	}
}

// lastLine returns the last line of a text that ends in a line break.
func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return lines[len(lines)-1]
}

// errNoTable is why the neighbour table of unreadable() cannot be read.
var errNoTable = errors.New("no table on this scripted machine")

// unreadable is a machine whose neighbour table cannot be read at all.
func unreadable() discover.Script {
	return discover.Script{TableError: errNoTable}
}

// echoOnly is a run that names the echo request and nothing else (-PE), to
// one address of siteNetworks. It does not ask for the neighbour table by
// name, so a table that cannot be read does not refuse it: the run goes on
// and finds devices by their answers alone, as an ordinary scan does.
var echoOnly = []string{"-PE", "192.168.1.1"}

// TestATableThatCouldNotBeReadIsNotedByDefault runs the whole command on a
// machine whose neighbour table cannot be read. A device that answers
// nothing but address resolution is then missed, so the operator is told in
// a note, once, with the reason, without asking to hear more (-v). Only -q
// silences it, and a table that can be read has nothing to note.
func TestATableThatCouldNotBeReadIsNotedByDefault(t *testing.T) {
	const note = "Note: The neighbour table could not be read, so devices are found by their answers alone: " +
		"a device that answers nothing RaadMap sends can be missed. The reason given: no table on this scripted machine\n"
	for _, c := range []struct {
		what   string
		script discover.Script
		args   []string
		notes  int
	}{
		{"by default", unreadable(), echoOnly, 1},
		{"asked to say more", unreadable(), append(slices.Clone(echoOnly), "-v"), 1},
		{"asked for silence", unreadable(), append(slices.Clone(echoOnly), "-q"), 0},
		{"a table that can be read", answering(), echoOnly, 0},
	} {
		got := wholeRun(context.Background(), t, siteNetworks(), c.script, c.args...)
		if got.err != nil {
			t.Errorf("%s: %v", c.what, got.err)
			continue
		}
		if sent := got.run.wire.Sent(); !slices.Equal(sent, addrsOf("192.168.1.1")) {
			t.Fatalf("%s: the run sent to %v; this test is of a run that goes on without the table", c.what, sent)
		}
		if notes := strings.Count(got.stderr, note); notes != c.notes {
			t.Errorf("%s: the table that could not be read is noted %d time(s), want %d:\n%s", c.what, notes, c.notes, got.stderr)
		}
		if said := strings.Count(got.stderr, "could not be read"); said != c.notes {
			t.Errorf("%s: standard error speaks %d time(s) of a table that could not be read, want %d:\n%s", c.what, said, c.notes, got.stderr)
		}
	}
}

// TestAHostIsNotSaidToHaveIgnoredATableThatCouldNotBeRead runs the whole
// command where one host gives no answer, once on a machine whose neighbour
// table can be read and once on one where it cannot. The closing remark,
// and the line -v prints for the host, name what the host gave no answer
// to. The table is among those only when it was read: with a table nobody
// could read, "gave no answer to the neighbour table" would be untrue.
//
// The message at the start of the run is another matter. It says what the
// run is about to try, and it does try the table; that the table cannot be
// read is only known, and noted, once it has been tried.
func TestAHostIsNotSaidToHaveIgnoredATableThatCouldNotBeRead(t *testing.T) {
	args := append(slices.Clone(echoOnly), "-v")
	const withTable = "the neighbour table and an echo request, on attached networks"
	const answersAlone = "an echo request, on attached networks"

	read := wholeRun(context.Background(), t, siteNetworks(), answering(), args...)
	if read.err != nil {
		t.Fatalf("%v\n%s", read.err, read.stderr)
	}
	wantAll(t, "a run that read the table", read.stderr,
		"Host 192.168.1.1 is down: no answer to "+withTable+"\n",
		"1 host(s) gave no answer to "+withTable+", and were not scanned.")

	unread := wholeRun(context.Background(), t, siteNetworks(), unreadable(), args...)
	if unread.err != nil {
		t.Fatalf("%v\n%s", unread.err, unread.stderr)
	}
	wantAll(t, "a run that could not read the table", unread.stderr,
		"Host discovery tries "+withTable+"; a host that answers none of it is not scanned.",
		"Host 192.168.1.1 is down: no answer to "+answersAlone+"\n",
		"1 host(s) gave no answer to "+answersAlone+", and were not scanned.")
	for _, line := range strings.Split(unread.stderr, "\n") {
		if strings.Contains(line, "no answer to") && strings.Contains(line, "neighbour table") {
			t.Errorf("a host is said to have given no answer to a table that could not be read: %q", line)
		}
	}
}

// noTableReader is a machine whose build has no reader for the neighbour
// table of its system, as a build for Windows has none today.
func noTableReader() discover.Script {
	script := answering()
	script.NoTableReader = true
	return script
}

// TestABuildWithNoTableReaderDoesNotAnnounceTheTable runs the whole command
// as a build with no neighbour table reader runs it. The message at the
// start of a run says what host discovery is about to try. Such a build
// cannot try the table, and knows it before it starts, so the message
// leaves the table out: it must not announce a method the build cannot
// use.
//
// The rest stays as it is on any machine whose table cannot be read. The
// run goes on, the note says that devices are found by their answers
// alone, the report carries the caveat, and no host is said to have given
// no answer to the table. A run that asks for the table by name is
// refused, as not implemented on this system.
func TestABuildWithNoTableReaderDoesNotAnnounceTheTable(t *testing.T) {
	const reason = "reading the neighbour table is not implemented on this system yet"
	const answersAlone = "an echo request, on attached networks"
	files := newReportFiles(t)
	args := append(append(slices.Clone(echoOnly), "-v"), files.options()...)
	got := wholeRun(context.Background(), t, siteNetworks(), noTableReader(), args...)
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.stderr)
	}
	wantAll(t, "a build with no table reader", got.stderr,
		"Host discovery tries "+answersAlone+"; a host that answers none of it is not scanned.\n",
		"Host 192.168.1.1 is down: no answer to "+answersAlone+"\n",
		"1 host(s) gave no answer to "+answersAlone+", and were not scanned.",
		"Note: "+output.NeighbourTableUnread(reason).Text+"\n")
	for _, line := range strings.Split(got.stderr, "\n") {
		if strings.Contains(line, "neighbour table") && !strings.HasPrefix(line, "Note: The neighbour table could not be read") {
			t.Errorf("a build that cannot read the neighbour table names it as something it tries: %q", line)
		}
	}
	want := output.NeighbourTableUnread(reason)
	if caveats := caveatLines(t, readFile(t, files.jsonLines)); len(caveats) != 1 || caveats[0] != want {
		t.Errorf("the caveats of the JSON lines = %+v, want %+v: the caveat stays on a build with no reader", caveats, want)
	}

	// The build with a reader announces the table, with the same options.
	read := wholeRun(context.Background(), t, siteNetworks(), answering(), append(slices.Clone(echoOnly), "-v")...)
	if read.err != nil {
		t.Fatalf("%v\n%s", read.err, read.stderr)
	}
	wantAll(t, "a build with a table reader", read.stderr,
		"Host discovery tries the neighbour table and an echo request, on attached networks; a host that answers none of it is not scanned.\n")

	// Asked for by name, the table is refused before anything is sent.
	for _, option := range []string{"-PR", "--local-network"} {
		refused := wholeRun(context.Background(), t, siteNetworks(), noTableReader(), option, "192.168.1.1")
		var refusal *cli.RefusedError
		if !errors.As(refused.err, &refusal) || !strings.Contains(refused.err.Error(), option+" is not implemented on this system yet") {
			t.Errorf("%s on a build with no table reader: err = %v, want it refused as not implemented here", option, refused.err)
		}
		if sent := refused.run.wire.Sent(); len(sent) != 0 {
			t.Errorf("%s was refused, yet the run sent to %v", option, sent)
		}
	}
}

// readingsOfASweep is how many times a sweep of one pass reads the
// neighbour table: before the pass and after it.
const readingsOfASweep = 2

// TestTheTableIsNamedOnlyForHostsWhoseSweepReadIt runs the whole command
// over two hosts that give no answer, one host to a sweep (--host-group 1),
// on a machine whose neighbour table cannot be read during one of the two
// sweeps: the first, then the second.
//
// What a host gave no answer to is a fact of the sweep that looked for it,
// not of the run. The host whose sweep read the table gave no answer to the
// table, and the line -v prints for it and the closing remark say so. The
// other host was judged by its answers alone, and has a line and a sentence
// that leave the table out. A reading that failed once must not take the
// table out of what is said of every host after it.
//
// The run named the echo request and nothing else, so it connected to no
// port to find its hosts. The closing remark is therefore the two sentences
// and no more: it does not go on to "a host that filters those ports",
// which would speak of ports the remark never named.
func TestTheTableIsNamedOnlyForHostsWhoseSweepReadIt(t *testing.T) {
	const withTable = "the neighbour table and an echo request, on attached networks"
	const answersAlone = "an echo request, on attached networks"
	first, second := "192.168.1.1", "192.168.1.3"
	args := []string{"-PE", first, second, "--host-group", "1", "-v"}
	for _, c := range []struct {
		what string
		// failed are the readings of the table that fail, counted from 1.
		failed []int
		// without is the host whose sweep could not read the table, and
		// with the host whose sweep could.
		without, with string
	}{
		{"the first sweep could not read the table", []int{1, 2}, first, second},
		{"the second sweep could not read the table", []int{3, 4}, second, first},
	} {
		script := answering()
		script.TableError, script.FailedReadings = errNoTable, c.failed
		got := wholeRun(context.Background(), t, siteNetworks(), script, args...)
		if got.err != nil {
			t.Fatalf("%s: %v\n%s", c.what, got.err, got.stderr)
		}
		if readings := got.run.wire.Readings(); readings != 2*readingsOfASweep {
			t.Fatalf("%s: the table was read %d time(s); this test needs two sweeps of %d readings each", c.what, readings, readingsOfASweep)
		}
		wantAll(t, c.what, got.stderr,
			"Host "+c.with+" is down: no answer to "+withTable+"\n",
			"Host "+c.without+" is down: no answer to "+answersAlone+"\n",
			"1 host(s) gave no answer to "+withTable+", and were not scanned. "+
				"1 host(s) gave no answer to "+answersAlone+", and were not scanned.\n")
		if strings.Contains(got.stderr, "-Pn") || strings.Contains(got.stderr, "those ports") {
			t.Errorf("%s: a run that connected to no port speaks of ports to filter, or of -Pn:\n%s", c.what, got.stderr)
		}
	}
}

// TestADiscoveryDoesNotCallAnAddressEmptyWhenItsSweepCouldNotReadTheTable
// runs a whole local network discovery, kept to IPv4, over the five
// addresses of siteNetworks, none of which answers, one address to a sweep
// (--host-group 1). The run asks whether the table can be read before it
// starts, which is reading 1, and it can. Then the sweeps read it, twice
// each.
//
// The closing remark of a discovery says that the addresses that gave no
// answer are taken to hold no device. That holds for an address whose sweep
// read the table, which is what shows a device that answers nothing else.
// An address whose sweep could not read it is not called empty: the remark
// says of those, and of no others, that they may hold a device.
func TestADiscoveryDoesNotCallAnAddressEmptyWhenItsSweepCouldNotReadTheTable(t *testing.T) {
	const empty = " address(es) gave no answer and are taken to hold no device."
	const unknown = " address(es) gave no answer while the neighbour table could not be read, and may hold a device that answers nothing RaadMap sends."
	// The readings of the sweeps, counted after the question before the run.
	firstSweep := []int{2, 3}
	everySweep := []int{2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	for _, c := range []struct {
		what   string
		failed []int
		want   string
	}{
		{"every sweep read the table", nil, "5" + empty},
		{"the first sweep could not read the table", firstSweep, "4" + empty + " 1" + unknown},
		{"no sweep could read the table", everySweep, "5" + unknown},
	} {
		script := discover.Script{}
		if c.failed != nil {
			script.TableError, script.FailedReadings = errNoTable, c.failed
		}
		got := wholeRun(context.Background(), t, siteNetworks(), script, "--local-network", "-4", "--host-group", "1")
		if got.err != nil {
			t.Fatalf("%s: %v\n%s", c.what, got.err, got.stderr)
		}
		if readings, want := got.run.wire.Readings(), 1+len(en0Sweep)*readingsOfASweep; readings != want {
			t.Fatalf("%s: the table was read %d time(s); this test takes the question and %d sweeps of %d readings each, %d in all",
				c.what, readings, len(en0Sweep), readingsOfASweep, want)
		}
		if !strings.HasSuffix(got.stderr, c.want+"\n") {
			t.Errorf("%s: standard error does not end with the remark %q:\n%s", c.what, c.want, got.stderr)
		}
		if said := strings.Count(got.stderr, "taken to hold no device") + strings.Count(got.stderr, "may hold a device"); said != strings.Count(c.want, "address(es)") {
			t.Errorf("%s: the remark has a sentence too many:\n%s", c.what, got.stderr)
		}
		noted := strings.Contains(got.stderr, "Note: "+output.NeighbourTableUnread(errNoTable.Error()).Text+"\n")
		if noted != (c.failed != nil) {
			t.Errorf("%s: that the table could not be read is noted: %v, want %v\n%s", c.what, noted, c.failed != nil, got.stderr)
		}
	}
}

// TestADiscoveryThatFindsNothingSaysItsOutputFilesHoldNoHosts runs the
// whole command where a discovery with no target finds no address: no IPv4
// network to sweep, and no IPv6 device that answers or is known. The run is
// refused as a mistake in the command line, only after it has asked, and by
// then the files it named are open; the message says that they hold no
// hosts.
//
// That sentence is for a run that named a file. A run whose results go to
// standard output alone, by default or by name, has no file to account for,
// and a message about output files would send its reader looking for one.
func TestADiscoveryThatFindsNothingSaysItsOutputFilesHoldNoHosts(t *testing.T) {
	dir := t.TempDir()
	records, lines := filepath.Join(dir, "devices.jsonl"), filepath.Join(dir, "devices.grep")
	for _, c := range []struct {
		what string
		// outputs are the output options of the run, and files the files
		// they name.
		outputs []string
		files   []string
		// sentence is what the refusal says of the files, or "" when it
		// must say nothing of them.
		sentence string
	}{
		{"no output named", nil, nil, ""},
		{"standard output named", []string{"-oJ", "-"}, nil, ""},
		{"one file named", []string{"-oJ", records}, []string{records},
			"The output file this run named was opened before it asked, and holds no hosts"},
		{"two files named", []string{"-oJ", records, "-oG", lines}, []string{records, lines},
			"The output files this run named were opened before it asked, and hold no hosts"},
	} {
		args := append([]string{"--local-network", "-6"}, c.outputs...)
		got := wholeRun(context.Background(), t, siteNetworks(), discover.Script{}, args...)
		var usage *cli.UsageError
		if !errors.As(got.err, &usage) || !strings.Contains(got.err.Error(), "found no address to look for") {
			t.Fatalf("%s: err = %v, want the run refused as a mistake in the command line", c.what, got.err)
		}
		switch refusal := got.err.Error(); {
		case c.sentence == "" && strings.Contains(refusal, "output file"):
			t.Errorf("%s: the refusal %q speaks of output files, and the run named none", c.what, refusal)
		case !strings.HasSuffix(refusal, c.sentence):
			t.Errorf("%s: the refusal %q does not end %q", c.what, refusal, c.sentence)
		}
		if asked := got.run.wire.Groups(); !slices.Equal(asked, addrsOf("ff02::1%en0")) {
			t.Errorf("%s: all-nodes requests = %v: the run is refused only after it has asked", c.what, asked)
		}
		for _, file := range c.files {
			if written := readFile(t, file); written != "" {
				t.Errorf("%s: the output file %s of a refused run holds %q, want nothing", c.what, file, written)
			}
		}
		if got.stdout != "" {
			t.Errorf("%s: a refused run printed a report: %q", c.what, got.stdout)
		}
	}
}

// TestARefusalForNothingFoundSaysTheTableWasNotReadWhole runs the whole
// command where a discovery with no target finds no address, on machines
// whose neighbour table the search for IPv6 devices could not read whole.
//
// The run is refused, writes no report, and with -q prints no note, so the
// refusal is the one place left to say what may be why nothing was found:
//
//   - The search could not read the table, which holds a device it would
//     have found. The refusal says so in the sentence of the note, and no
//     longer claims that no device "was already known to this system":
//     nobody could look.
//   - Rows of the table were passed over. The claim stands for the rows
//     that were read, and the refusal adds that a device can be missed.
//
// A table read whole adds nothing, and the sentence about the output files
// still closes the message.
func TestARefusalForNothingFoundSaysTheTableWasNotReadWhole(t *testing.T) {
	const known = "or was already known to this system"
	// On each machine no IPv6 device answers. The first holds a device in
	// its table that the search would have added, had it read the table.
	// The others hold only a device with a public address, which a search
	// leaves out, so they too find nothing.
	unreadBySearch := discover.Script{
		Table:      []discover.Entry{neighbour("fe80::7%en0", "en0")},
		TableError: errNoTable, FailedReadings: []int{searchReading},
	}
	whole := discover.Script{Table: []discover.Entry{neighbour("2001:db8::9", "en0")}}
	partial := whole
	partial.UnreadRows = 2
	// Inside the refusal a caveat's sentence goes on after other words, so
	// it begins with a small letter; the rest is the caveat's, word for word.
	searchSentence := "Whether this system already knew of one is not known: the" +
		strings.TrimPrefix(output.IPv6SearchTableUnread(errNoTable.Error()).Text, "The")
	rowsSentence := "Even so, at" + strings.TrimSuffix(strings.TrimPrefix(output.NeighbourTablePartial(2).Text, "At"), ".")
	records := filepath.Join(t.TempDir(), "devices.jsonl")
	const fileSentence = ". The output file this run named was opened before it asked, and holds no hosts"

	for _, c := range []struct {
		what   string
		script discover.Script
		args   []string
		// said must be in the refusal, and claimsKnown says whether it
		// may still claim that the system knew of no device.
		said        string
		claimsKnown bool
	}{
		{"the search could not read the table", unreadBySearch, nil, searchSentence, false},
		{"the search could not read the table, asked for silence", unreadBySearch, []string{"-q"}, searchSentence, false},
		{"the search could not read the table, a file named", unreadBySearch, []string{"-oJ", records}, searchSentence + fileSentence, false},
		{"rows passed over", partial, nil, rowsSentence, true},
		{"rows passed over, asked for silence", partial, []string{"-q"}, rowsSentence, true},
		{"a table read whole", whole, nil, "", true},
	} {
		args := append([]string{"--local-network", "-6"}, c.args...)
		got := wholeRun(context.Background(), t, siteNetworks(), c.script, args...)
		var usage *cli.UsageError
		if !errors.As(got.err, &usage) || !strings.Contains(got.err.Error(), "found no address to look for") {
			t.Fatalf("%s: err = %v, want the run refused for finding no address", c.what, got.err)
		}
		if readings := got.run.wire.Readings(); readings != searchReading {
			t.Fatalf("%s: the table was read %d time(s); this test takes reading %d to be the search's", c.what, readings, searchReading)
		}
		refusal := got.err.Error()
		if !strings.HasSuffix(refusal, c.said) {
			t.Errorf("%s: the refusal %q does not end %q", c.what, refusal, c.said)
		}
		if strings.Contains(refusal, known) != c.claimsKnown {
			t.Errorf("%s: the refusal %q; that it says %q should be %v", c.what, refusal, known, c.claimsKnown)
		}
		if c.said == "" && (strings.Contains(refusal, "could not") || strings.Contains(refusal, "passed over")) {
			t.Errorf("%s: the refusal %q speaks of a table that was not read whole", c.what, refusal)
		}
		if strings.Contains(refusal, "..") || strings.HasSuffix(refusal, ".") {
			t.Errorf("%s: the refusal %q is not one message of whole sentences", c.what, refusal)
		}
	}
}
