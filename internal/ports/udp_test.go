package ports

import (
	"slices"
	"strings"
	"testing"
)

// TestTheUDPHundredIsAHundredPortsEachWithAReason checks RaadMap's own
// ranking of UDP ports: a hundred different ports, every one inside the
// port range and carrying the service or the practice that puts it there.
func TestTheUDPHundredIsAHundredPortsEachWithAReason(t *testing.T) {
	if len(udpRanked) != DefaultUDPCount {
		t.Fatalf("the ranking holds %d ports, want %d", len(udpRanked), DefaultUDPCount)
	}
	seen := map[int]bool{}
	for _, kp := range udpRanked {
		if kp.Port < MinPort || kp.Port > MaxPort {
			t.Errorf("port %d is outside the range", kp.Port)
		}
		if seen[kp.Port] {
			t.Errorf("port %d is ranked twice", kp.Port)
		}
		seen[kp.Port] = true
		if strings.TrimSpace(kp.Reason) == "" {
			t.Errorf("port %d has no reason", kp.Port)
		}
	}
	top := TopUDP(DefaultUDPCount)
	if len(top) != DefaultUDPCount || !slices.IsSorted(top) {
		t.Errorf("TopUDP(%d) = %d ports, sorted %v", DefaultUDPCount, len(top), slices.IsSorted(top))
	}
}

// TestTopUDPFollowsTheRanking checks that the first ports of the ranking
// are the ones a short list holds, and that a list longer than the ranking
// is filled from the low port numbers.
func TestTopUDPFollowsTheRanking(t *testing.T) {
	if got := TopUDP(3); !slices.Equal(got, []int{53, 123, 161}) {
		t.Errorf("TopUDP(3) = %v, want DNS, NTP and SNMP", got)
	}
	if TopUDP(0) != nil {
		t.Error("TopUDP(0) names ports")
	}
	longer := TopUDP(DefaultUDPCount + 5)
	if len(longer) != DefaultUDPCount+5 || !slices.Contains(longer, 1) {
		t.Errorf("TopUDP(%d) = %d ports, want the hundred and the lowest unranked ports", DefaultUDPCount+5, len(longer))
	}
	if all := TopUDP(MaxPort + 10); len(all) != MaxPort {
		t.Errorf("TopUDP past the range gives %d ports, want %d", len(all), MaxPort)
	}
}

// TestServiceUDPGivesRegisteredNamesOnly checks the guess offered for a UDP
// port: the registered name, and nothing for a port listed by practice or
// not listed at all.
func TestServiceUDPGivesRegisteredNamesOnly(t *testing.T) {
	if name, ok := ServiceUDP(53); !ok || name != "domain" {
		t.Errorf("ServiceUDP(53) = %q, %v", name, ok)
	}
	if name, ok := ServiceUDP(51820); ok {
		t.Errorf("a port listed by practice was given the registered name %q", name)
	}
	if _, ok := ServiceUDP(40000); ok {
		t.Error("a port outside the ranking was given a name")
	}
	if ReasonUDP(51820) == "" {
		t.Error("a port listed by practice has no reason")
	}
}

// TestSelectionSortsItemsByTransport checks how the marks "T:" and "U:"
// divide an expression: a mark holds for its item and those after it, and
// an item before any mark is for both transports.
func TestSelectionSortsItemsByTransport(t *testing.T) {
	cases := []struct {
		expr     string
		tcp, udp []int
	}{
		{"53", []int{53}, []int{53}},
		{"U:53,161,T:22,80", []int{22, 80}, []int{53, 161}},
		{"443,U:53", []int{443}, []int{53, 443}},
		{"T:1-3,u:5-6", []int{1, 2, 3}, []int{5, 6}},
		{"U:53,T:53", []int{53}, []int{53}},
	}
	for _, c := range cases {
		sel, err := ParseSelection(c.expr)
		if err != nil {
			t.Errorf("ParseSelection(%q): %v", c.expr, err)
			continue
		}
		if got := sel.For(TCP); !slices.Equal(got, c.tcp) {
			t.Errorf("%q: TCP ports %v, want %v", c.expr, got, c.tcp)
		}
		if got := sel.For(UDP); !slices.Equal(got, c.udp) {
			t.Errorf("%q: UDP ports %v, want %v", c.expr, got, c.udp)
		}
	}
}

// TestANamedSetIsTheSetOfItsTransport checks that top100 means the hundred
// most common ports of the transport it is asked for.
func TestANamedSetIsTheSetOfItsTransport(t *testing.T) {
	sel, err := ParseSelection("top100")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sel.For(TCP), Top100()) || !slices.Equal(sel.For(UDP), TopUDP(DefaultUDPCount)) {
		t.Error("top100 is not the TCP hundred for TCP and the UDP hundred for UDP")
	}
	marked, err := ParseSelection("U:top10")
	if err != nil {
		t.Fatal(err)
	}
	if len(marked.For(TCP)) != 0 || !slices.Equal(marked.For(UDP), TopUDP(10)) {
		t.Errorf("U:top10 = TCP %v, UDP %v", marked.For(TCP), marked.For(UDP))
	}
}

// TestSelectionNamesTheItemUnderAMark checks that a caller can learn which
// item was placed under a transport's mark, as it was typed, to refuse it
// when that transport is not scanned.
func TestSelectionNamesTheItemUnderAMark(t *testing.T) {
	sel, err := ParseSelection("80, U:53 ,t:22")
	if err != nil {
		t.Fatal(err)
	}
	if sel.Names(UDP) != "U:53" || sel.Names(TCP) != "t:22" {
		t.Errorf("items under marks: UDP %q, TCP %q", sel.Names(UDP), sel.Names(TCP))
	}
	bare, _ := ParseSelection("80")
	if bare.Names(UDP) != "" || bare.Names(TCP) != "" {
		t.Error("an expression with no mark names an item under one")
	}
}

// TestSCTPItemsAreReadUnderTheirMark checks that "S:" files items under
// SCTP, that an item under no mark serves SCTP too, and that the reader of
// options that take TCP ports alone refuses an SCTP item with the item
// quoted and the reason given.
func TestSCTPItemsAreReadUnderTheirMark(t *testing.T) {
	sel, err := ParseSelection("22,S:9,3868,T:80")
	if err != nil {
		t.Fatal(err)
	}
	if got := sel.For(SCTP); !slices.Equal(got, []int{9, 22, 3868}) {
		t.Errorf("SCTP ports %v, want 9, 22 and 3868", got)
	}
	if got := sel.For(TCP); !slices.Equal(got, []int{22, 80}) {
		t.Errorf("TCP ports %v, want 22 and 80", got)
	}
	if sel.Names(SCTP) != "S:9" {
		t.Errorf("the first SCTP item is %q", sel.Names(SCTP))
	}
	_, err = Parse("22,S:9")
	if err == nil || !strings.Contains(err.Error(), `"S:9"`) || !strings.Contains(err.Error(), "SCTP") {
		t.Errorf("S:9 was answered with %v", err)
	}
}

// TestTheSCTPSetIsTheRegistrysOwn checks the ports an SCTP INIT scan tries
// by default against assignments of the IANA registry every reader of it
// can find: Diameter, M3UA and the 5G NG application protocol.
func TestTheSCTPSetIsTheRegistrysOwn(t *testing.T) {
	all := SCTPRegistered()
	if len(all) != 88 || !slices.IsSorted(all) {
		t.Errorf("%d registered SCTP ports, want 88 in order", len(all))
	}
	for port, name := range map[int]string{3868: "diameter", 2905: "m3ua", 38412: "ng-control", 23: ""} {
		if got := SCTPName(port); got != name {
			t.Errorf("SCTPName(%d) = %q, want %q", port, got, name)
		}
	}
	if top := TopOf(SCTP, 3); !slices.Equal(top, all[:3]) {
		t.Errorf("TopOf(SCTP, 3) = %v", top)
	}
}

// TestParseRefusesAUDPItem checks that the reader for options that take TCP
// ports alone says so when it is given a UDP port.
func TestParseRefusesAUDPItem(t *testing.T) {
	_, err := Parse("22,U:53")
	if err == nil || !strings.Contains(err.Error(), `"U:53"`) || !strings.Contains(err.Error(), "only TCP ports") {
		t.Errorf("U:53 was answered with %v", err)
	}
}
