package discover

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// The recorded answer holds one IPv4 and one IPv6 message, then the message
// that ends it. The tests below make further entries from the two recorded
// ones by overwriting single fields at the offsets worked out here by hand
// from rtnetlink(7), not by the parser, so that they check the parser's
// reading of the layout against the kernel's own bytes:
//
//	 0  nlmsghdr (16 bytes)
//	16  ndmsg: family, pads, interface index at 20, state at 24
//	28  attribute NDA_DST: its value at 32 (4 bytes for IPv4, 16 for IPv6)
//	    attribute NDA_LLADDR: its value at 40 (IPv4) or 52 (IPv6), 6 bytes
//	    attribute NDA_PROBES
//	    attribute NDA_CACHEINFO: its first counter, the ticks since the
//	    entry was confirmed, at 60 (IPv4) or 72 (IPv6)
const (
	recordedIPv4Size  = 76
	recordedIPv6Size  = 88
	recordedIndexAt   = 20
	recordedStateAt   = 24
	recordedAddressAt = 32
	recordedIPv4MACAt = 40
	recordedIPv6MACAt = 52
	recordedIPv4Ticks = 60
	recordedIPv6Ticks = 72
)

// recordedOrder is the byte order of the machine the answer was recorded on.
var recordedOrder = binary.LittleEndian

// neighbourMessage describes an entry to make from a recorded message.
type neighbourMessage struct {
	address  string
	hardware string
	index    uint32
	state    uint16
	ticks    uint32
}

// encode overwrites the fields of a copy of the recorded message of the
// address's family.
func (m neighbourMessage) encode(t *testing.T, recorded []byte) []byte {
	t.Helper()
	addr := netip.MustParseAddr(m.address)
	msg, macAt, ticksAt := append([]byte(nil), recorded[:recordedIPv4Size]...), recordedIPv4MACAt, recordedIPv4Ticks
	if addr.Is6() {
		msg = append([]byte(nil), recorded[recordedIPv4Size:recordedIPv4Size+recordedIPv6Size]...)
		macAt, ticksAt = recordedIPv6MACAt, recordedIPv6Ticks
	}
	recordedOrder.PutUint32(msg[recordedIndexAt:], m.index)
	recordedOrder.PutUint16(msg[recordedStateAt:], m.state)
	copy(msg[recordedAddressAt:], addr.AsSlice())
	hardware, err := net.ParseMAC(m.hardware)
	if err != nil {
		t.Fatal(err)
	}
	copy(msg[macAt:], hardware)
	recordedOrder.PutUint32(msg[ticksAt:], m.ticks)
	return msg
}

// dumpOf builds a kernel answer holding the given entries and the recorded
// closing message.
func dumpOf(t *testing.T, messages ...neighbourMessage) []byte {
	t.Helper()
	recorded := loadRecording(t, "linux-neighbours.hex").data
	var dump []byte
	for _, m := range messages {
		dump = append(dump, m.encode(t, recorded)...)
	}
	return append(dump, recorded[recordedIPv4Size+recordedIPv6Size:]...)
}

func TestParseRecordedLoopbackAnswer(t *testing.T) {
	rec := loadRecording(t, "linux-neighbours.hex")
	if len(rec.data) != recordedIPv4Size+recordedIPv6Size+nlHeaderSize+4 {
		t.Fatalf("the recording is %d bytes; the offsets in this file no longer describe it", len(rec.data))
	}
	entries, err := parseNeighbourDump(rec.data, recordedOrder, time.Now(), testInterface)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("the loopback addresses need no resolution and are no neighbours, yet %d entries were read: %+v", len(entries), entries)
	}
}

func TestParseNeighbourStates(t *testing.T) {
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	dump := dumpOf(t,
		neighbourMessage{address: "192.0.2.1", hardware: "00:00:5e:00:53:01", index: 2, state: nudReachable, ticks: 120},
		neighbourMessage{address: "192.0.2.2", hardware: "02:00:5e:00:53:02", index: 2, state: nudStale, ticks: 4500},
		neighbourMessage{address: "192.0.2.3", hardware: "00:00:5e:00:53:03", index: 2, state: nudDelay, ticks: 90000},
		neighbourMessage{address: "192.0.2.4", hardware: "00:00:5e:00:53:04", index: 3, state: nudProbe, ticks: 90000},
		neighbourMessage{address: "192.0.2.5", hardware: "00:00:00:00:00:00", index: 2, state: nudIncomplete},
		neighbourMessage{address: "192.0.2.6", hardware: "00:00:5e:00:53:06", index: 2, state: nudFailed, ticks: 100},
		neighbourMessage{address: "192.0.2.7", hardware: "00:00:5e:00:53:07", index: 2, state: nudPermanent},
		neighbourMessage{address: "224.0.0.251", hardware: "01:00:5e:00:00:fb", index: 2, state: nudNoARP},
		neighbourMessage{address: "fe80::200:5eff:fe00:5308", hardware: "00:00:5e:00:53:08", index: 2, state: nudReachable},
		neighbourMessage{address: "fd00:db8::9", hardware: "00:00:5e:00:53:09", index: 2, state: nudStale, ticks: 30000},
	)
	entries, err := parseNeighbourDump(dump, recordedOrder, now, testInterface)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 9 {
		t.Fatalf("%d entries, want 9 (the multicast group is no device): %+v", len(entries), entries)
	}

	reachable := entryFor(t, entries, "192.0.2.1")
	if reachable.Hardware.String() != "00:00:5e:00:53:01" || reachable.Interface != "if2" || !reachable.Confirmed.Equal(now) ||
		reachable.Verifying || reachable.Permanent {
		t.Errorf("reachable entry = %+v", reachable)
	}
	if stale := entryFor(t, entries, "192.0.2.2"); !stale.Complete() || !stale.Confirmed.Equal(now.Add(-45*time.Second)) || stale.Verifying {
		t.Errorf("stale entry = %+v; 4500 ticks are 45 seconds", stale)
	}
	for _, address := range []string{"192.0.2.3", "192.0.2.4"} {
		if e := entryFor(t, entries, address); !e.Verifying || !e.Complete() || !e.Confirmed.Equal(now.Add(-15*time.Minute)) {
			t.Errorf("%s, which the kernel is checking, = %+v", address, e)
		}
	}
	if e := entryFor(t, entries, "192.0.2.4"); e.Interface != "if3" {
		t.Errorf("interface = %q, want if3", e.Interface)
	}
	for _, address := range []string{"192.0.2.5", "192.0.2.6"} {
		if e := entryFor(t, entries, address); e.Complete() || !e.Confirmed.IsZero() {
			t.Errorf("%s has no resolved hardware address, yet = %+v", address, e)
		}
	}
	if e := entryFor(t, entries, "192.0.2.7"); !e.Permanent || !e.Complete() {
		t.Errorf("permanent entry = %+v", e)
	}
	if e := entryFor(t, entries, "fe80::200:5eff:fe00:5308%if2"); e.Hardware.String() != "00:00:5e:00:53:08" || !e.Confirmed.Equal(now) {
		t.Errorf("link-local IPv6 entry = %+v", e)
	}
	if e := entryFor(t, entries, "fd00:db8::9"); e.Addr.Zone() != "" || !e.Confirmed.Equal(now.Add(-5*time.Minute)) {
		t.Errorf("IPv6 entry that is not link-local = %+v", e)
	}
}

func TestParseNeighbourDumpReportsARefusal(t *testing.T) {
	dump := dumpOf(t)
	recordedOrder.PutUint16(dump[nlTypeAt:], nlMsgError)
	if _, err := parseNeighbourDump(dump, recordedOrder, time.Now(), testInterface); !errors.Is(err, errNetlinkRefused) {
		t.Errorf("err = %v, want the kernel's refusal", err)
	}
}

func TestParseNeighbourDumpRefusesATruncatedAnswer(t *testing.T) {
	dump := dumpOf(t, neighbourMessage{address: "192.0.2.1", hardware: "00:00:5e:00:53:01", index: 2, state: nudReachable})
	if _, err := parseNeighbourDump(dump[:recordedIPv4Size-8], recordedOrder, time.Now(), testInterface); err == nil {
		t.Error("an answer cut short was read without complaint")
	}
}

// TestParseNeighbourSurvivesAnyBytes feeds the parser the recording with
// each byte in turn changed: whatever it reads, it must not fail in any way
// but by returning an error.
func TestParseNeighbourSurvivesAnyBytes(t *testing.T) {
	dump := dumpOf(t, neighbourMessage{address: "192.0.2.1", hardware: "00:00:5e:00:53:01", index: 2, state: nudReachable},
		neighbourMessage{address: "fe80::1", hardware: "00:00:5e:00:53:02", index: 2, state: nudStale})
	for i := range dump {
		for _, value := range []byte{0x00, 0x01, 0x7f, 0xff} {
			changed := append([]byte(nil), dump...)
			changed[i] = value
			_, _ = parseNeighbourDump(changed, recordedOrder, time.Now(), testInterface)
		}
	}
}
