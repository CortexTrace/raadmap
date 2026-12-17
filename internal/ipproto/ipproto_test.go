package ipproto

import (
	"strings"
	"testing"
)

// TestTheCopyOfTheRegistryIsWhole checks that every line of the data file
// is read, so a line damaged in an edit cannot drop a protocol in silence,
// and that the numbers it holds are the ones the registry assigns.
func TestTheCopyOfTheRegistryIsWhole(t *testing.T) {
	lines := 0
	for line := range strings.SplitSeq(registry, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines++
		if len(strings.Split(line, "\t")) != columns {
			t.Errorf("a line of the registry copy does not have %d columns: %q", columns, line)
		}
	}
	assigned := 0
	for n := range Count {
		if _, ok := Lookup(n); ok {
			assigned++
		}
	}
	if lines != assigned || assigned != 151 {
		t.Errorf("%d lines read as %d assigned numbers, want 151 of each (0 to 147, 253, 254 and 255)", lines, assigned)
	}
}

// TestTheNamesAreTheRegistrysKeywords checks numbers whose keywords every
// reader knows, and the numbers that have none.
func TestTheNamesAreTheRegistrysKeywords(t *testing.T) {
	want := map[int]string{
		0: "hopopt", 1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 41: "ipv6", 47: "gre",
		50: "esp", 58: "ipv6-icmp", 89: "ospfigp", 124: "isis-over-ipv4", 132: "sctp",
		61: "", 148: "", 253: "", 255: "", -1: "", 256: "",
	}
	for n, name := range want {
		if got := Name(n); got != name {
			t.Errorf("Name(%d) = %q, want %q", n, got, name)
		}
	}
	if e, ok := Lookup(44); !ok || !e.IPv6Extension || e.Keyword != "IPv6-Frag" {
		t.Errorf("Lookup(44) = %+v, %v", e, ok)
	}
	// Numbers the registry assigns with no keyword are assigned all the
	// same; numbers it leaves unassigned are not.
	for n, want := range map[int]bool{61: true, 253: true, 148: false, 252: false} {
		if _, ok := Lookup(n); ok != want {
			t.Errorf("Lookup(%d) assigned = %v, want %v", n, ok, want)
		}
	}
}
