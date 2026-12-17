package output

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// grepLines renders a report for line tools and returns its lines.
func grepLines(t *testing.T, r Report) []string {
	t.Helper()
	return strings.Split(strings.TrimSuffix(string(render(t, FormatGrep, r)), "\n"), "\n")
}

// statusLines returns the status lines of a rendered report, one for each
// address, and detailLines the lines that carry everything else.
func statusLines(lines []string) (status, detail []string) {
	for _, line := range lines[1 : len(lines)-1] {
		if strings.Contains(line, "\tStatus: ") {
			status = append(status, line)
		} else {
			detail = append(detail, line)
		}
	}
	return status, detail
}

func TestGrepReportShape(t *testing.T) {
	lines := grepLines(t, fullReport())
	if len(lines) != 8 {
		t.Fatalf("%d lines, want a comment, two lines for each of three hosts and a comment", len(lines))
	}
	if !strings.HasPrefix(lines[0], "# RaadMap 0.1.0-dev scan started Tue Dec 15 07:20:00 2026 as: raadmap -ports top1000") {
		t.Errorf("opening line = %q", lines[0])
	}
	if want := "# RaadMap done at Tue Dec 15 07:20:12 2026 -- 3 addresses (2 up) scanned in 12.34 seconds"; lines[7] != want {
		t.Errorf("closing line = %q, want %q", lines[7], want)
	}
	if want := "Host: 127.0.0.1 (localhost)\tStatus: Up"; lines[1] != want {
		t.Errorf("status line of the first host = %q, want %q", lines[1], want)
	}
	fields := strings.Split(lines[2], "\t")
	if len(fields) != 4 || fields[0] != "Host: 127.0.0.1 (localhost)" || !strings.HasPrefix(fields[1], "Ports: ") ||
		fields[2] != "Ignored State: closed (990)" || fields[3] != "OS: Debian; Linux" {
		t.Errorf("fields of the first host's second line = %q", fields)
	}
	if want := []string{"Host: 127.0.0.2 ()\tStatus: Down", "Host: 127.0.0.2 ()\tIgnored State: filtered (1000)"}; !slices.Equal(lines[5:7], want) {
		t.Errorf("host that did not answer = %q, want %q", lines[5:7], want)
	}
}

// TestGrepStatusLineComesFirstAndStandsAlone covers the tools that list the
// hosts that are up by searching for the status: every address has exactly
// one status line, it comes before the address's other line, and it holds
// the Host field and the status and nothing else, so a search may be
// anchored at either end.
func TestGrepStatusLineComesFirstAndStandsAlone(t *testing.T) {
	statusLine := regexp.MustCompile(`^Host: \S+ \([^\t]*\)\tStatus: (Up|Down)$`)
	for name, build := range goldenReports {
		r := build()
		lines := grepLines(t, r)
		status, detail := statusLines(lines)
		if len(status) != len(r.Stats.HostDetails) {
			t.Errorf("%s: %d status lines for %d addresses", name, len(status), len(r.Stats.HostDetails))
		}
		for _, line := range status {
			if !statusLine.MatchString(line) {
				t.Errorf("%s: status line %q holds more than the host and its status", name, line)
			}
		}
		for _, line := range detail {
			host, _, _ := strings.Cut(line, "\t")
			at := slices.Index(lines, line)
			if at < 1 || lines[at-1] != host+"\tStatus: Up" && lines[at-1] != host+"\tStatus: Down" {
				t.Errorf("%s: the line %q does not follow its host's status line", name, line)
			}
		}
	}
}

// TestGrepAHostWithNothingMoreToSayHasOneLine covers a host discovery: an
// address of which only the status is known has its status line alone.
func TestGrepAHostWithNothingMoreToSayHasOneLine(t *testing.T) {
	r := Report{Stats: Stats{Hosts: 2, HostDetails: []Host{{IP: "127.0.0.1", Up: true}, {IP: "127.0.0.2"}}}}
	want := []string{"Host: 127.0.0.1 ()\tStatus: Up", "Host: 127.0.0.2 ()\tStatus: Down"}
	if lines := grepLines(t, r); !slices.Equal(lines[1:len(lines)-1], want) {
		t.Errorf("lines = %q, want %q", lines[1:len(lines)-1], want)
	}
}

// TestGrepHostFieldNamesTheHost checks the name in the brackets after the
// address: the name the operator gave, failing that the first name the
// address resolves back to, and nothing when it has neither. A name server's
// answer is cleaned like any other text from outside.
func TestGrepHostFieldNamesTheHost(t *testing.T) {
	for _, c := range []struct {
		host Host
		want string
	}{
		{Host{IP: "192.0.2.1", Name: "given.test", ReverseNames: []string{"reverse.test"}}, "Host: 192.0.2.1 (given.test)"},
		{Host{IP: "192.0.2.1", Name: "192.0.2.1", ReverseNames: []string{"reverse.test", "second.test"}}, "Host: 192.0.2.1 (reverse.test)"},
		{Host{IP: "192.0.2.1", ReverseNames: []string{"reverse.test"}}, "Host: 192.0.2.1 (reverse.test)"},
		{Host{IP: "192.0.2.1"}, "Host: 192.0.2.1 ()"},
		{Host{IP: "192.0.2.1", ReverseNames: []string{"a/b, c)\tStatus: Down\nHost: 192.0.2.9 ()"}}, `Host: 192.0.2.1 (a|b; c)\tStatus:Down\nHost:192.0.2.9 ())`},
	} {
		if got := grepHostField(hostReport{Host: c.host}); got != c.want {
			t.Errorf("host field of %+v = %q, want %q", c.host, got, c.want)
		}
	}
}

func TestGrepPortEntries(t *testing.T) {
	ports := strings.TrimPrefix(strings.Split(grepLines(t, fullReport())[2], "\t")[1], "Ports: ")
	entries := strings.Split(ports, ", ")
	if len(entries) != 10 {
		t.Fatalf("%d port entries, want 10", len(entries))
	}
	want := map[string]bool{
		"22/open/tcp//ssh//OpenSSH 9.6p1 Debian 4 (protocol 2.0; Linux)/": true,
		"23/closed/tcp//telnet?///":                                       true,
		"25/filtered/tcp//smtp?///":                                       true,
		"111/filtered/tcp//unknown///":                                    true,
		"443/open/tcp//ssl|http//Grafana 11.4.0/":                         true,
		"8443/open/tcp//tls///":                                           true,
	}
	for _, entry := range entries {
		if values := strings.Split(entry, "/"); len(values) != 8 {
			t.Errorf("entry %q has %d values, want seven and a closing slash", entry, len(values)-1)
		}
		delete(want, entry)
	}
	for missing := range want {
		t.Errorf("no entry %q in %q", missing, ports)
	}
}

func TestGrepReplacesSeparatorsInServiceText(t *testing.T) {
	r := Report{Records: []Record{{Host: "a/b,c", IP: "127.0.0.1", Port: 80, Protocol: ProtocolTCP, State: StateOpen,
		Service: "http", Product: "Apache/2.4, mod_x", Version: "1/2"}}}
	line := grepLines(t, r)[2]
	if want := "Host: 127.0.0.1 (a|b;c)\tPorts: 80/open/tcp//http//Apache|2.4; mod_x 1|2/"; line != want {
		t.Errorf("line = %q\nwant   %q", line, want)
	}
}

// TestGrepValueCannotImitateAField covers a tool that searches the whole line
// for a field, as "grep 'Status: Down'" does: text a service supplied must
// not hold a label followed by a value, however the colons and spaces are
// arranged.
func TestGrepValueCannotImitateAField(t *testing.T) {
	for in, want := range map[string]string{
		"x Status: Down":  "x Status:Down",
		"Status:  Up":     "Status:Up",
		"Status: : : Up":  "Status:::Up",
		"a: b: c":         "a:b:c",
		"::1":             "::1",
		"12:30:00 uptime": "12:30:00 uptime",
	} {
		if got := grepValue(in); got != want {
			t.Errorf("grepValue(%q) = %q, want %q", in, got, want)
		}
	}
}
