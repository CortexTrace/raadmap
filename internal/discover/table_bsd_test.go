//go:build darwin

package discover

import (
	"encoding/binary"
	"slices"
	"testing"
	"time"
)

// recordedLifetime is the lifetime of an IPv4 neighbour entry on the Mac
// the recordings were made on (net.link.ether.inet.max_age).
const recordedLifetime = 1200 * time.Second

func TestParseRecordedIPv4Table(t *testing.T) {
	rec := loadRecording(t, "darwin-arp.hex")
	entries, unread, err := parseRouteDump(rec.data, testInterface, confirmedFromExpiry(recordedLifetime))
	if err != nil || unread != 0 {
		t.Fatalf("%v, with %d message(s) passed over", err, unread)
	}
	// Twelve messages: nine neighbours, this machine's own address and two
	// multicast groups, which are no device.
	if len(entries) != 9 {
		t.Fatalf("%d entries, want 9: %+v", len(entries), entries)
	}
	router := entryFor(t, entries, "192.0.2.3")
	if router.Hardware.String() != "00:00:5e:00:53:02" || router.Interface != "if15" || router.Permanent {
		t.Errorf("router = %+v", router)
	}
	if age := rec.captured.Sub(router.Confirmed); age < 0 || age > recentConfirmation {
		t.Errorf("the router, in use when recorded, was confirmed %s before the recording", age)
	}
	idle := entryFor(t, entries, "192.0.2.5")
	if age := rec.captured.Sub(idle.Confirmed); age < 40*time.Minute {
		t.Errorf("an entry long past its expiry was confirmed %s before the recording", age)
	}
	if static := entryFor(t, entries, "192.0.2.1"); !static.Permanent {
		t.Errorf("an entry set by hand should be permanent: %+v", static)
	}
	for _, e := range entries {
		if e.Addr.IsMulticast() || !e.Complete() {
			t.Errorf("unexpected entry %+v", e)
		}
	}
}

// TestRecordedEntriesAnswerOnlyWhenFresh applies the rule a sweep uses to
// the recording: an entry confirmed within the minute answers, an older one
// does not, and neither does one set by hand.
func TestRecordedEntriesAnswerOnlyWhenFresh(t *testing.T) {
	rec := loadRecording(t, "darwin-arp.hex")
	entries, unread, err := parseRouteDump(rec.data, testInterface, confirmedFromExpiry(recordedLifetime))
	if err != nil || unread != 0 {
		t.Fatalf("%v, with %d message(s) passed over", err, unread)
	}
	before := newSnapshot(entries)
	want := map[string]bool{
		"192.0.2.3": true, "192.0.2.6": true, "192.0.2.7": true, "192.0.2.8": true,
		"192.0.2.1": false, "192.0.2.4": false, "192.0.2.5": false, "192.0.2.9": false, "192.0.2.10": false,
	}
	for _, e := range entries {
		if got := e.answered(rec.captured, before); got != want[e.Addr.String()] {
			t.Errorf("%s: answered = %v, want %v (confirmed %s before)", e.Addr, got, want[e.Addr.String()], rec.captured.Sub(e.Confirmed))
		}
	}
}

func TestParseRecordedIPv6Table(t *testing.T) {
	rec := loadRecording(t, "darwin-ndp.hex")
	entries, unread, err := parseRouteDump(rec.data, testInterface, confirmedFromExpiry(recordedLifetime))
	if err != nil || unread != 0 {
		t.Fatalf("%v, with %d message(s) passed over", err, unread)
	}
	// Of twelve messages one is a neighbour: the others are this machine's
	// own addresses, one on each interface, and the loopback route.
	if len(entries) != 1 {
		t.Fatalf("%d entries, want 1: %+v", len(entries), entries)
	}
	neighbour := entries[0]
	if neighbour.Addr.String() != "fe80::200:5eff:fe00:5305%if15" || neighbour.Hardware.String() != "02:00:5e:00:53:06" ||
		neighbour.Interface != "if15" || !neighbour.Confirmed.IsZero() {
		t.Errorf("neighbour = %+v; a link-local address keeps its zone and an IPv6 entry is not dated", neighbour)
	}
}

func TestParseRouteDumpRefusesATruncatedMessage(t *testing.T) {
	rec := loadRecording(t, "darwin-arp.hex")
	if _, _, err := parseRouteDump(rec.data[:len(rec.data)-10], testInterface, confirmedFromExpiry(recordedLifetime)); err == nil {
		t.Error("a table cut short was read without complaint")
	}
}

// Where the tests below damage a routing message of the recording, which was
// made on macOS (struct rt_msghdr in route(4) and <net/route.h>).
const (
	// routeVersionAt is where a message holds the version of the routing
	// messages it is written in, straight after its length.
	routeVersionAt = 2
	// routeFirstAddressAt is where the addresses of a message begin, after
	// its header; the first byte of an address is its own length.
	routeFirstAddressAt = 92
)

// routingMessages returns a copy of a dump and where each of its routing
// messages begins, read from the length each message opens with.
func routingMessages(t *testing.T, recorded []byte) (dump []byte, starts []int) {
	t.Helper()
	dump = slices.Clone(recorded)
	for at := 0; len(dump)-at > routeLengthSize; {
		starts = append(starts, at)
		at += int(binary.NativeEndian.Uint16(dump[at:]))
	}
	return dump, starts
}

// TestARoutingMessageThatCannotBeReadIsPassedOver damages one message of
// the recorded table in each of two ways the routing parser rejects: a
// version it does not know, and an address whose length cannot be right.
// The device of that message is lost and counted; every other device is
// still read. Before, one such message made the whole table unreadable, and
// with it every device on the network.
func TestARoutingMessageThatCannotBeReadIsPassedOver(t *testing.T) {
	rec := loadRecording(t, "darwin-arp.hex")
	const router = 1 // the second message of the recording is 192.0.2.3
	for what, damage := range map[string]func(message []byte){
		"a version the parser does not know": func(message []byte) { message[routeVersionAt] = 0xff },
		"an address of no length":            func(message []byte) { message[routeFirstAddressAt] = 0 },
	} {
		dump, starts := routingMessages(t, rec.data)
		damage(dump[starts[router]:])
		entries, unread, err := parseRouteDump(dump, testInterface, confirmedFromExpiry(recordedLifetime))
		if err != nil {
			t.Errorf("%s: %v; one message that cannot be read must not hide the rest", what, err)
			continue
		}
		if unread != 1 || len(entries) != 8 {
			t.Errorf("%s: %d entries with %d message(s) passed over, want the other 8 and a count of 1", what, len(entries), unread)
		}
		for _, e := range entries {
			if e.Addr.String() == "192.0.2.3" {
				t.Errorf("%s: the damaged message was still read as %+v", what, e)
			}
		}
		entryFor(t, entries, "192.0.2.1")
		entryFor(t, entries, "192.0.2.10")
	}
}

// TestATableOfWhichNothingCanBeReadIsAnError keeps the other side of that
// rule: when no message at all can be read, the table is in a form this
// build does not know, and saying "no devices" would be a guess. The caller
// is told, and refuses what needs the table.
func TestATableOfWhichNothingCanBeReadIsAnError(t *testing.T) {
	rec := loadRecording(t, "darwin-arp.hex")
	dump, starts := routingMessages(t, rec.data)
	for _, at := range starts {
		dump[at+routeVersionAt] = 0xff
	}
	entries, unread, err := parseRouteDump(dump, testInterface, confirmedFromExpiry(recordedLifetime))
	if err == nil {
		t.Fatalf("a table of %d unreadable messages was read as %d entries with %d passed over", len(starts), len(entries), unread)
	}
	if empty, unread, err := parseRouteDump(nil, testInterface, confirmedFromExpiry(recordedLifetime)); err != nil || unread != 0 || len(empty) != 0 {
		t.Errorf("an empty table: %v, %d entries, %d passed over; a machine with no neighbour is no error", err, len(empty), unread)
	}
}
