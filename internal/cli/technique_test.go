package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/scan"
)

// TestTheKindOfScanIsTheOneAskedFor checks that a scan is by ordinary
// connection unless -sS asks otherwise, by either spelling.
func TestTheKindOfScanIsTheOneAskedFor(t *testing.T) {
	env := testEnv(nil, "")
	env.System = "linux"
	for _, c := range []struct {
		args []string
		want scan.Technique
	}{
		{nil, scan.TechniqueConnect},
		{[]string{"-sT"}, scan.TechniqueConnect},
		{[]string{"--connect"}, scan.TechniqueConnect},
		{[]string{"--unprivileged"}, scan.TechniqueConnect},
		{[]string{"-sS"}, scan.TechniqueSYN},
		{[]string{"--syn"}, scan.TechniqueSYN},
		{[]string{"-sSV"}, scan.TechniqueSYN},
	} {
		p := build(t, env, append(c.args, "127.0.0.1")...)
		if p.Scan.Technique != c.want {
			t.Errorf("%q plans technique %d, want %d", c.args, p.Scan.Technique, c.want)
		}
	}
	if p := build(t, env, "-sS", "127.0.0.1"); !p.Scan.Identify {
		t.Error("a half-open scan no longer identifies the services it finds")
	}
}

// TestAHalfOpenScanAndAUDPScanRunTogether checks that -sS beside -sU plans
// a half-open scan of the TCP ports and a scan of the UDP ports in one
// run, as -sT beside -sU does with a scan by connection.
func TestAHalfOpenScanAndAUDPScanRunTogether(t *testing.T) {
	env := testEnv(nil, "")
	env.System = "linux"
	for _, args := range [][]string{{"-sS", "-sU"}, {"-sSU"}, {"-sUS"}, {"--syn", "--udp"}} {
		p := build(t, env, append(args, "-p", "U:53,T:22,80", "127.0.0.1")...)
		if p.Scan.Technique != scan.TechniqueSYN || len(p.Ports) != 2 || len(p.UDPPorts) != 1 {
			t.Errorf("%q plans technique %d with %d TCP and %d UDP port(s), want a half-open scan of 2 and 1",
				args, p.Scan.Technique, len(p.Ports), len(p.UDPPorts))
		}
	}
}

// TestAHalfOpenScanCannotBeAskedForTwoWays checks the contradictions: the
// two kinds of scan together, and a half-open scan with the promise to
// need no privileges. Neither is settled quietly in favour of one.
func TestAHalfOpenScanCannotBeAskedForTwoWays(t *testing.T) {
	env := testEnv(nil, "")
	env.System = "linux"
	for _, args := range [][]string{{"-sS", "-sT"}, {"--syn", "--connect"}, {"-sS", "--unprivileged"}, {"-q", "--packet-trace"}} {
		err := buildError(t, env, append(args, "127.0.0.1")...)
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Errorf("%q gave %v, want a usage error", args, err)
		}
	}
	for _, arg := range []string{"--syn=false", "--connect=false", "--unprivileged=false"} {
		if _, err := Parse([]string{arg, "127.0.0.1"}); err == nil {
			t.Errorf("%s was accepted; a kind of scan has no opposite to switch to", arg)
		}
	}
}

// TestAHalfOpenScanIsRefusedOnWindows checks that -sS is refused there
// with its reason and what to use, and planned everywhere else.
func TestAHalfOpenScanIsRefusedOnWindows(t *testing.T) {
	env := testEnv(nil, "")
	env.System = "windows"
	err := buildError(t, env, "-sS", "127.0.0.1")
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("-sS on Windows gave %v, want a refusal", err)
	}
	for _, part := range []string{"-sS", "Windows", "capture driver", "-sT"} {
		if !strings.Contains(refused.Msg, part) {
			t.Errorf("the refusal does not hold %q: %s", part, refused.Msg)
		}
	}
	if p := build(t, env, "-sT", "127.0.0.1"); p.Scan.Technique != scan.TechniqueConnect {
		t.Error("a scan by connection was not planned on Windows")
	}
	// Nothing offered on Windows asks what these ask, so nothing is
	// offered in their place.
	for _, option := range []string{"-sY", "-sO", "--traceroute"} {
		if err := buildError(t, env, option, "127.0.0.1"); !errors.As(err, &refused) || strings.Contains(refused.Msg, "-sT") {
			t.Errorf("%s on Windows: %v, want a refusal that offers no scan by connection", option, err)
		}
	}
	if p := build(t, env, "-sS", "-sL", "127.0.0.1"); !p.ListOnly {
		t.Error("listing the targets, which sends nothing, was refused for -sS")
	}
	for _, system := range []string{"linux", "darwin", "freebsd"} {
		env.System = system
		if p := build(t, env, "-sS", "127.0.0.1"); p.Scan.Technique != scan.TechniqueSYN {
			t.Errorf("-sS was not planned on %s", system)
		}
	}
}

// TestPacketTraceReachesThePlan checks the trace is off unless asked for.
func TestPacketTraceReachesThePlan(t *testing.T) {
	env := testEnv(nil, "")
	if build(t, env, "127.0.0.1").PacketTrace {
		t.Error("a packet trace was planned unasked")
	}
	if !build(t, env, "--packet-trace", "127.0.0.1").PacketTrace {
		t.Error("--packet-trace did not reach the plan")
	}
}

// TestWhatWasRefusedAndIsNowOffered checks that the spellings moved out of
// the refusals are options, and that the help lists them as offered.
func TestWhatWasRefusedAndIsNowOffered(t *testing.T) {
	if lookup.short["sS"] == nil || lookup.refuseShort["sS"] != nil {
		t.Error("-sS should be an option and no longer a refusal")
	}
	if lookup.long["packet-trace"] == nil || lookup.refuseLong["packet-trace"] != nil {
		t.Error("--packet-trace should be an option and no longer a refusal")
	}
	offered, refusedPart, _ := strings.Cut(Help("0.0.0"), "NOT OFFERED")
	for _, name := range []string{"--syn", "-sS", "--packet-trace"} {
		if !strings.Contains(offered, name) {
			t.Errorf("the help does not offer %s", name)
		}
	}
	if strings.Contains(refusedPart, "-sS") && strings.Contains(refusedPart, "half-open (SYN) scanning") {
		t.Error("the help still lists half-open scanning as not offered")
	}
}

// TestEveryTalkerIsRefusedBesideQuiet checks each option that prints on
// standard error against -q, and that the talkers go together freely: the
// two traces are told apart, and neither stands in for the other.
func TestEveryTalkerIsRefusedBesideQuiet(t *testing.T) {
	env := testEnv(nil, "")
	for _, talker := range [][]string{{"-v"}, {"-d"}, {"--stats-every", "1s"}, {"--packet-trace"}, {"--version-trace"}} {
		err := buildError(t, env, append(append([]string{"-q"}, talker...), "127.0.0.1")...)
		var usage *UsageError
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), "-q prints nothing on standard error") {
			t.Errorf("-q with %q gave %v, want the two refused together", talker, err)
		}
	}
	p := build(t, env, "--packet-trace", "--version-trace", "-v", "--stats-every", "1s", "127.0.0.1")
	if !p.PacketTrace || !p.VersionTrace {
		t.Errorf("both traces asked for, and the plan has packet trace %v and version trace %v", p.PacketTrace, p.VersionTrace)
	}
	if p := build(t, env, "--packet-trace", "127.0.0.1"); p.VersionTrace {
		t.Error("--packet-trace switched the version trace on")
	}
	if p := build(t, env, "--version-trace", "127.0.0.1"); p.PacketTrace {
		t.Error("--version-trace switched the packet trace on")
	}
}
