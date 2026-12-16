package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/targets"
)

// The tests in this file hold the command to one promise: nothing it prints
// on a terminal carries a character the terminal could act on, whoever
// supplied the words. The words RaadMap did not write come from the
// operating system as a rule (the name of an interface, the reason a
// reading failed), and the terminal does not rest on that.

// hostileInterface is the name of a network interface as no honest system
// names one: it carries an escape sequence that clears the screen and one
// that moves the cursor up a line, to write over what was printed there. No
// system promises that such a name is printable text.
const hostileInterface = "en\x1b[2J\x1b[1A9"

// hostileInterfaceShown is hostileInterface as every line of the command
// shows it: each escape character written out.
const hostileInterfaceShown = `en\x1b[2J\x1b[1A9`

// escape is the character every terminal escape sequence begins with.
const escape = "\x1b"

// hostileNetworks is a machine whose one interface, beside the loopback, is
// named hostileInterface. It carries a private IPv4 block, a link-local
// IPv6 block, whose addresses carry the name as their zone, and a block of
// public addresses, which a sweep with no target leaves out with a note
// that names the network.
func hostileNetworks() []discover.Network {
	return []discover.Network{
		{Interface: "lo0", Prefix: netip.MustParsePrefix("127.0.0.0/8"), Local: netip.MustParseAddr("127.0.0.1"), Loopback: true},
		{Interface: hostileInterface, Prefix: netip.MustParsePrefix("192.168.1.0/30"), Local: netip.MustParseAddr("192.168.1.2")},
		{Interface: hostileInterface, Prefix: netip.MustParsePrefix("fe80::/64"), Local: netip.MustParseAddr("fe80::2%" + hostileInterface)},
		{Interface: hostileInterface, Prefix: netip.MustParsePrefix("203.0.113.0/28"), Local: netip.MustParseAddr("203.0.113.9")},
	}
}

// wantSafeForATerminal fails the test for each line of text that holds a
// character a terminal could act on.
func wantSafeForATerminal(t *testing.T, what, text string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if line != output.Printable(line) {
			t.Errorf("%s: a character a terminal could act on was printed raw: %q", what, line)
		}
	}
}

// TestAHostileInterfaceNameNeverReachesTheTerminalRaw runs the whole
// command, asked to say all it can (-v three times), on a machine whose
// interface is named with escape sequences. The name is in a note of the
// plan (the network of public addresses that is left out), in a message of
// local network discovery (where the all-nodes request went out), and in
// the messages of the scan itself, as the zone of each link-local address.
// Each of those is printed, and none of them raw: every line the screen
// prints goes through one sanitiser, whatever part of the program wrote it.
func TestAHostileInterfaceNameNeverReachesTheTerminalRaw(t *testing.T) {
	device := "fe80::1%" + hostileInterface
	script := discover.Script{AllNodes: addrsOf(device)}
	got := wholeRun(context.Background(), t, hostileNetworks(), script, "--local-network", "-v", "-v", "-v")
	if got.err != nil {
		t.Fatalf("%v\n%q", got.err, got.stderr)
	}
	wantAll(t, "standard error, which names the interface in each kind of line", got.stderr,
		"Note: The network 203.0.113.0/28 on "+hostileInterfaceShown+" is not in a private range",
		"answered the IPv6 all-nodes query on "+hostileInterfaceShown+"\n",
		"Host fe80::1%"+hostileInterfaceShown+" is up: ")
	wantSafeForATerminal(t, "standard error", got.stderr)
	wantSafeForATerminal(t, "the readable report on standard output", got.stdout)
	if !strings.Contains(got.stdout, "fe80::1%"+hostileInterfaceShown) {
		t.Errorf("the readable report does not list the device, so this test shows nothing of it:\n%q", got.stdout)
	}
	if strings.Contains(got.stderr+got.stdout, escape) {
		t.Errorf("an escape character reached the terminal:\n%q\n%q", got.stderr, got.stdout)
	}
}

// TestARefusalIsWrittenOutLikeANote checks that a refusal and a note show
// one text the same way. A search for IPv6 devices that could not read the
// neighbour table says so in a note, with the reason; when it then finds
// nothing, the refusal gives the same sentence with the same reason. Both
// go through one sanitiser, so the reason reads the same in the two lines
// and neither carries a character a terminal could act on.
func TestARefusalIsWrittenOutLikeANote(t *testing.T) {
	script := discover.Script{TableError: errors.New(hostileReason), FailedReadings: []int{searchReading}}
	got := wholeRun(context.Background(), t, siteNetworks(), script, "--local-network", "-6")
	var usage *cli.UsageError
	if !errors.As(got.err, &usage) {
		t.Fatalf("err = %v, want the run refused for finding no address\n%q", got.err, got.stderr)
	}
	var refusal bytes.Buffer
	if code := fail(stdio{err: &refusal}, got.err); code != exitUsage {
		t.Errorf("exit code %d, want %d", code, exitUsage)
	}
	const reasonShown = "The reason given: " + hostileReasonShown
	wantAll(t, "the note", got.stderr, reasonShown+"\n")
	wantAll(t, "the refusal", refusal.String(), reasonShown+"\n")
	wantSafeForATerminal(t, "the note", got.stderr)
	wantSafeForATerminal(t, "the refusal", refusal.String())
	if lines := strings.Count(refusal.String(), "\n"); lines != 2 {
		t.Errorf("the refusal is %d line(s), want the message and the hint:\n%q", lines, refusal.String())
	}
}

// TestARefusalThatNamesAHostileInterfaceIsWrittenOut checks the refusal of
// a plan: a sweep with no target on a network too large to cover names the
// network, and with it the interface.
func TestARefusalThatNamesAHostileInterfaceIsWrittenOut(t *testing.T) {
	networks := []discover.Network{
		{Interface: hostileInterface, Prefix: netip.MustParsePrefix("10.0.0.0/8"), Local: netip.MustParseAddr("10.0.0.2")},
	}
	opts, err := cli.Parse([]string{"--local-network"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = cli.Build(context.Background(), opts, cli.Env{Networks: func() ([]discover.Network, error) { return networks, nil }})
	if !errors.Is(err, targets.ErrTooMany) {
		t.Fatalf("err = %v, want the sweep refused as too large", err)
	}
	var refusal bytes.Buffer
	fail(stdio{err: &refusal}, err)
	wantAll(t, "the refusal", refusal.String(), "10.0.0.0/8 on "+hostileInterfaceShown+" (a block of")
	wantSafeForATerminal(t, "the refusal", refusal.String())
}

// TestAListOfTargetsIsWrittenOut checks the list -sL prints: an address
// whose zone is a hostile interface name is one line, written out like
// every other line of the command.
func TestAListOfTargetsIsWrittenOut(t *testing.T) {
	plan := &cli.Plan{Targets: []targets.Target{
		{Addr: netip.MustParseAddr("192.168.1.1")},
		{Addr: netip.MustParseAddr("fe80::1%" + hostileInterface)},
	}}
	var out, errOut bytes.Buffer
	listTargets(stdio{out: &out, err: &errOut}, plan)
	if want := "192.168.1.1\nfe80::1%" + hostileInterfaceShown + "\n"; out.String() != want {
		t.Errorf("the list = %q, want %q", out.String(), want)
	}
	if want := "2 address(es) listed; nothing was sent to any of them.\n"; errOut.String() != want {
		t.Errorf("standard error = %q, want %q", errOut.String(), want)
	}
}
