package honeypot

import (
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
)

// sig is a signature of the given weight, matched on the greeting.
func sig(id, program string, weight float64) fingerprint.Signature {
	return fingerprint.Signature{ID: id, Honeypot: program, Weight: weight, Probe: "greeting"}
}

// hassh is a signature of the given weight, matched on the SSH algorithm
// digest.
func hassh(id, program string, weight float64) fingerprint.Signature {
	return fingerprint.Signature{ID: id, Honeypot: program, Weight: weight, Probe: "ssh-kexinit", Part: fingerprint.PartHASSHServer}
}

// TestRealHostsAreNotReported runs hosts a real network holds, including
// oddly configured ones, and requires no assessment for any of them.
func TestRealHostsAreNotReported(t *testing.T) {
	cases := map[string]Host{
		"a current Debian server whose SSH greeting a honeypot also copies": {
			Ports: []Port{
				{Number: 22, Service: "ssh", Product: "OpenSSH", OS: "Debian", Signatures: []fingerprint.Signature{sig("deb12", "Cowrie", 0.2)}},
				{Number: 80, Service: "http", Product: "nginx"},
			},
			Scanned: 1000, Open: 2,
		},
		"one SSH server listening on three ports": {
			Ports: []Port{
				{Number: 22, Service: "ssh", Registered: "ssh", Greeting: []byte("SSH-2.0-OpenSSH_9.6\r\n")},
				{Number: 2222, Service: "ssh", Greeting: []byte("SSH-2.0-OpenSSH_9.6\r\n")},
				{Number: 22222, Service: "ssh", Greeting: []byte("SSH-2.0-OpenSSH_9.6\r\n")},
			},
			Scanned: 1000, Open: 3,
		},
		"a mail and file host whose stock greetings honeypots copy": {
			Ports: []Port{
				{Number: 21, Service: "ftp", Registered: "ftp", Signatures: []fingerprint.Signature{sig("ftp-ready", "Dionaea", 0.45)}},
				{Number: 110, Service: "pop3", Registered: "pop3", Signatures: []fingerprint.Signature{sig("pop3-ready", "Heralding", 0.15)}},
				{Number: 143, Service: "imap", Registered: "imap", Signatures: []fingerprint.Signature{sig("imap-ready", "Heralding", 0.15)}},
			},
			Scanned: 1000, Open: 3,
		},
		"a NAT router forwarding to Debian, Ubuntu and a Windows desktop": {
			Ports: []Port{
				{Number: 22, Service: "ssh", Registered: "ssh", OS: "Debian", Signatures: []fingerprint.Signature{sig("deb12", "Cowrie", 0.2)}},
				{Number: 2222, Service: "ssh", OS: "Ubuntu", Signatures: []fingerprint.Signature{sig("tpot24", "T-Pot", 0.15)}},
				{Number: 3389, Service: "ms-wbt-server", Registered: "ms-wbt-server", OS: "Windows"},
			},
			Scanned: 1000, Open: 3,
		},
		"a mail and file host on a steady path": {
			Ports: []Port{
				{Number: 21, Service: "ftp", Registered: "ftp", Signatures: []fingerprint.Signature{sig("ftp-ready", "Dionaea", 0.45)}},
				{Number: 143, Service: "imap", Registered: "imap", Signatures: []fingerprint.Signature{sig("imap-ready", "Heralding", 0.15)}},
			},
			Scanned: 1000, Open: 2, Latencies: evenly(40, 30*time.Millisecond),
		},
		"a Synology NAS sending its default FTP greeting on a steady path": {
			Ports: []Port{
				{Number: 21, Service: "ftp", Registered: "ftp", Signatures: []fingerprint.Signature{sig("diskstation", "Dionaea", 0.45)}},
				{Number: 5000, Service: "http"},
			},
			Scanned: 1000, Open: 2, Latencies: evenly(40, 30*time.Millisecond),
		},
		"a protocol gateway with SSH, Modbus and DNP3 on their registered ports": {
			Ports: []Port{
				{Number: 22, Service: "ssh", Registered: "ssh", Product: "OpenSSH", OS: "Debian"},
				{Number: 502, Service: "modbus", Registered: "mbap"},
				{Number: 20000, Service: "dnp3", Registered: "dnp"},
			},
			Scanned: 1000, Open: 3,
		},
		"a firewall that accepts every connection": {
			Scanned: 1000, Open: 1000,
		},
		"a Linux host running Samba, which states a Windows release": {
			Ports: []Port{
				{Number: 22, Service: "ssh", OS: "Ubuntu"},
				{Number: 445, Service: "smb", OS: "Windows"},
			},
			Scanned: 1000, Open: 2,
		},
		"a web server on its own ports and one moved to the port of another service": {
			Ports: []Port{
				{Number: 80, Registered: "http", Service: "http"},
				{Number: 443, Registered: "https", Service: "http"},
				{Number: 8080, Registered: "http-alt", Service: "http"},
				{Number: 22, Registered: "ssh", Service: "http"},
			},
			Scanned: 1000, Open: 4,
		},
		"a Linux host serving a database release that also runs on Linux": {
			Ports: []Port{
				{Number: 22, Service: "ssh", OS: "Ubuntu"},
				{Number: 1433, Product: "Microsoft SQL Server", Version: "16.0.4135"},
			},
			Scanned: 1000, Open: 2,
		},
		"a controller with its own web page and file transfer": {
			Ports: []Port{
				{Number: 102, Service: "s7"},
				{Number: 502, Service: "modbus"},
				{Number: 80, Service: "http"},
				{Number: 21, Service: "ftp"},
			},
			Scanned: 1000, Open: 4,
		},
		"a host far away that answers evenly": {
			Latencies: evenly(20, 40*time.Millisecond),
			Scanned:   1000, Open: 1,
		},
	}
	for name, h := range cases {
		if got := Assess(h); got != nil {
			t.Errorf("%s: reported as a likely honeypot: %+v", name, *got)
		}
	}
}

// evenly returns n latencies of d each.
func evenly(n int, d time.Duration) []time.Duration {
	out := make([]time.Duration, n)
	for i := range out {
		out[i] = d
	}
	return out
}

// TestHoneypotsAreReported runs hosts that show a honeypot's signs and
// requires each to be reported with the confidence its signs earn, its
// programs and a reason for every sign.
func TestHoneypotsAreReported(t *testing.T) {
	cases := []struct {
		name       string
		host       Host
		confidence string
		programs   []string
		reasons    int
	}{
		{
			name: "an SSH honeypot with its default greeting and algorithms",
			host: Host{Ports: []Port{{Number: 2222, Service: "ssh", Signatures: []fingerprint.Signature{
				sig("greeting", "Cowrie", 0.45), hassh("hassh", "Cowrie", 0.75)}}}},
			confidence: output.ConfidenceHigh, programs: []string{"Cowrie"}, reasons: 2,
		},
		{
			name: "one program answering for unrelated services",
			host: Host{
				Ports: []Port{
					{Number: 21, Registered: "ftp", Greeting: []byte("220 ready\r\n")},
					{Number: 23, Registered: "telnet", Greeting: []byte("220 ready\r\n")},
					{Number: 25, Registered: "smtp", Greeting: []byte("220 ready\r\n")},
				},
				Scanned: 100, Open: 100,
			},
			confidence: output.ConfidenceLow, reasons: 2,
		},
		{
			name:       "a service naming a honeypot in its greeting",
			host:       Host{Ports: []Port{{Number: 21, Signatures: []fingerprint.Signature{sig("named", "a honeypot program", 0.9)}}}},
			confidence: output.ConfidenceHigh, programs: []string{"a honeypot program"}, reasons: 1,
		},
		{
			name: "a controller beside a general-purpose server on a decoy's ports",
			host: Host{Ports: []Port{
				{Number: 5020, Service: "modbus"}, {Number: 10201, Service: "s7"},
				{Number: 623, UDP: true, Service: "ipmi"},
			}},
			confidence: output.ConfidenceLow, programs: []string{"Conpot"}, reasons: 2,
		},
		{
			name: "one handler answering as a web server on the ports of other services",
			host: Host{
				Ports: []Port{
					{Number: 22, Registered: "ssh", Service: "http"},
					{Number: 53, Registered: "domain", Service: "http"},
					{Number: 88, Registered: "kerberos", Service: "http"},
					{Number: 110, Registered: "pop3", Service: "http"},
					{Number: 389, Registered: "ldap", Service: "http"},
				},
				Scanned: 60, Open: 60,
			},
			confidence: output.ConfidenceLow, reasons: 2,
		},
		{
			name: "a Linux host serving a database release that runs on Windows alone, with a decoy's greeting",
			host: Host{Ports: []Port{
				{Number: 21, OS: "Linux", Signatures: []fingerprint.Signature{sig("ftp", "Dionaea", 0.5)}},
				{Number: 1433, Product: "Microsoft SQL Server", Version: "8.0.528"},
			}},
			confidence: output.ConfidenceMedium, programs: []string{"Dionaea"}, reasons: 2,
		},
		{
			name: "an SSH server whose algorithms belie its release and that stops early elsewhere",
			host: Host{Ports: []Port{
				{Number: 22, Service: "ssh", SSHContradictions: 3},
				{Number: 2200, Service: "ssh", SSHNoKeyExchange: true},
			}},
			confidence: output.ConfidenceLow, reasons: 2,
		},
	}
	for _, c := range cases {
		got := Assess(c.host)
		if got == nil {
			t.Errorf("%s: not reported", c.name)
			continue
		}
		if got.Confidence != c.confidence {
			t.Errorf("%s: confidence %s (score %v), want %s", c.name, got.Confidence, got.Score, c.confidence)
		}
		if strings.Join(got.Programs, ",") != strings.Join(c.programs, ",") {
			t.Errorf("%s: programs %q, want %q", c.name, got.Programs, c.programs)
		}
		if len(got.Reasons) != c.reasons {
			t.Errorf("%s: reasons %q, want %d", c.name, got.Reasons, c.reasons)
		}
	}
}

// TestOneSignatureCountsOnce requires a signature matched on two ports,
// and two signatures matched on one answer, to be weighed once, so that a
// weak default repeated cannot add up to a report.
func TestOneSignatureCountsOnce(t *testing.T) {
	weak := []fingerprint.Signature{sig("weak", "Cowrie", 0.4)}
	h := Host{Ports: []Port{{Number: 22, Signatures: weak}, {Number: 2200, Signatures: weak}}}
	if got := Assess(h); got != nil {
		t.Fatalf("one signature on two ports was reported: %+v", *got)
	}
	twice := []fingerprint.Signature{sig("one", "Dionaea", 0.45), sig("other", "Dionaea", 0.4)}
	if got := Assess(Host{Ports: []Port{{Number: 21, Signatures: twice}}}); got != nil {
		t.Fatalf("two signatures of one answer were reported: %+v", *got)
	}
}

// TestDefaultPortsAreNotCountedWhenEveryPortIsOpen requires the default
// ports of honeypot programs to be left out when every port is open, since
// every program's ports are then open alike.
func TestDefaultPortsAreNotCountedWhenEveryPortIsOpen(t *testing.T) {
	h := Host{Ports: []Port{{Number: 2121}, {Number: 5020}, {Number: 8800}}, Scanned: 60, Open: 60}
	for _, s := range signaturesOf(h) {
		t.Errorf("a sign was counted: %s", s.reason)
	}
}

// TestUniformTimingIsWeighed requires answers that all take the same time
// over a slow network to be a sign, and a sign too weak to report alone.
func TestUniformTimingIsWeighed(t *testing.T) {
	if _, ok := uniformTiming(evenly(20, 40*time.Millisecond)); !ok {
		t.Fatal("even answers over a slow network were not a sign")
	}
	if _, ok := uniformTiming(evenly(20, time.Millisecond)); ok {
		t.Fatal("even answers over a fast network were a sign")
	}
	varied := evenly(20, 40*time.Millisecond)
	for i := range varied {
		varied[i] += time.Duration(i) * time.Millisecond
	}
	if _, ok := uniformTiming(varied); ok {
		t.Fatal("varied answers were a sign")
	}
}

// TestOneProgramsPortsCountOnce requires the default ports of one program,
// named by a collection's set and by an observed set alike, to be weighed
// once, by the stronger set.
func TestOneProgramsPortsCountOnce(t *testing.T) {
	saved := convertedPorts
	defer func() { convertedPorts = saved }()
	convertedPorts = []portSet{{Name: "collection", Ports: []int{2121, 5020}, Honeypot: "Conpot", Weight: 0.2}}
	h := Host{Ports: []Port{{Number: 2121}, {Number: 5020}, {Number: 8800}}, Scanned: 1000, Open: 3}
	signs := signaturesOf(h)
	if len(signs) != 1 {
		t.Fatalf("got %d signs, want 1: %+v", len(signs), signs)
	}
	if signs[0].weight != observedPorts[0].Weight {
		t.Errorf("weight %v, want the stronger set's %v", signs[0].weight, observedPorts[0].Weight)
	}
}
