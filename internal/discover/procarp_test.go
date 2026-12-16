package discover

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcARP(t *testing.T) {
	f, err := os.Open("testdata/proc-net-arp.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	entries, unread, err := parseProcARP(f)
	if err != nil || unread != 0 {
		t.Fatalf("%v, with %d line(s) passed over", err, unread)
	}
	if len(entries) != 4 {
		t.Fatalf("%d entries, want 4: %+v", len(entries), entries)
	}
	if e := entryFor(t, entries, "192.0.2.1"); e.Hardware.String() != "00:00:5e:00:53:01" || e.Interface != "eth0" || e.Permanent || !e.Confirmed.IsZero() {
		t.Errorf("resolved entry = %+v", e)
	}
	if e := entryFor(t, entries, "192.0.2.7"); e.Complete() {
		t.Errorf("an entry still being resolved has no hardware address, yet = %+v", e)
	}
	if e := entryFor(t, entries, "192.0.2.9"); !e.Permanent || e.Hardware.String() != "02:00:5e:00:53:09" {
		t.Errorf("entry set by hand = %+v", e)
	}
	if e := entryFor(t, entries, "192.0.2.30"); e.Interface != "wlan0" {
		t.Errorf("interface = %q, want wlan0", e.Interface)
	}
}

// procARPHeading is the line that names the columns of /proc/net/arp.
const procARPHeading = "IP address       HW type     Flags       HW address            Mask     Device\n"

// Lines of /proc/net/arp that can be read, one before and one after the
// faulty line of a test.
const (
	procARPLineBefore = "192.0.2.1 0x1 0x2 00:00:5e:00:53:01 * eth0\n"
	procARPLineAfter  = "192.0.2.30 0x1 0x2 00:00:5e:00:53:1e * wlan0\n"
)

// unreadableProcARPLines are lines the reader cannot make an entry of, each
// by the fault it has.
var unreadableProcARPLines = map[string]string{
	"too few columns":      "192.0.2.5 0x1 0x2\n",
	"not an address":       "gateway 0x1 0x2 00:00:5e:00:53:05 * eth0\n",
	"flags not a number":   "192.0.2.5 0x1 up 00:00:5e:00:53:05 * eth0\n",
	"not a hardware addr.": "192.0.2.5 0x1 0x2 zz:00:5e:00:53:05 * eth0\n",
}

// TestParseProcARPPassesOverALineItCannotRead puts one line the reader
// cannot make an entry of between two it can. The faulty line is left out
// and counted, and the lines on both sides of it are read: before, one such
// line made the whole table unreadable, and with it every device in it.
func TestParseProcARPPassesOverALineItCannotRead(t *testing.T) {
	for fault, line := range unreadableProcARPLines {
		table := procARPHeading + procARPLineBefore + line + procARPLineAfter
		entries, unread, err := parseProcARP(strings.NewReader(table))
		if err != nil {
			t.Errorf("%s: %v; one line that cannot be read must not hide the rest", fault, err)
			continue
		}
		if unread != 1 || len(entries) != 2 {
			t.Errorf("%s: %d entries with %d line(s) passed over, want the other 2 and a count of 1: %+v", fault, len(entries), unread, entries)
			continue
		}
		if entries[0].Addr.String() != "192.0.2.1" || entries[1].Addr.String() != "192.0.2.30" {
			t.Errorf("%s: entries = %+v, want the line before the faulty one and the line after it", fault, entries)
		}
	}
}

// TestParseProcARPRefusesWhatItCannotRead covers a table of which no line
// can be read. That is a table this build cannot read, not a machine with
// no neighbour, and it is an error however many lines it has. A table with
// only its heading is a machine with no neighbour, and no error.
func TestParseProcARPRefusesWhatItCannotRead(t *testing.T) {
	everyFault := ""
	for fault, line := range unreadableProcARPLines {
		everyFault += line
		entries, unread, err := parseProcARP(strings.NewReader(procARPHeading + line))
		if err == nil || len(entries) != 0 || unread != 0 {
			t.Errorf("%s: a table whose one line cannot be read was read as %d entries with %d passed over", fault, len(entries), unread)
		}
	}
	_, _, err := parseProcARP(strings.NewReader(procARPHeading + everyFault))
	if want := fmt.Sprintf("none of its %d line(s) could be read: line 2:", len(unreadableProcARPLines)); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("a table of unreadable lines: %v, want an error that says %q", err, want)
	}
	if entries, unread, err := parseProcARP(strings.NewReader(procARPHeading)); err != nil || unread != 0 || len(entries) != 0 {
		t.Errorf("a table with only its heading: %v, %d entries, %d passed over; a machine with no neighbour is no error", err, len(entries), unread)
	}
}

// TestReadProcARPHandsOnTheCountOfLinesPassedOver reads a table from a
// file, as the Linux fallback does: the entries that could be read and the
// count of lines passed over both reach the caller, and a file that is not
// there is an error.
func TestReadProcARPHandsOnTheCountOfLinesPassedOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arp")
	table := procARPHeading + procARPLineBefore + unreadableProcARPLines["not an address"] + procARPLineAfter
	if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, unread, err := readProcARP(path)
	if err != nil || unread != 1 || len(entries) != 2 {
		t.Errorf("%v, %d entries, %d line(s) passed over; want 2 entries and a count of 1", err, len(entries), unread)
	}
	if _, _, err := readProcARP(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a table that is not there was read without complaint")
	}
}

// TestTheLinuxFallbackHandsOnTheCountOfLinesPassedOver reads a table through
// procARPFallback, which is all that Linux's systemTable does once netlink
// has failed. The count of lines passed over must come out of it: lose the
// count there and a machine that reads /proc/net/arp never notes a row it
// could not read, whatever the reader below it counted.
//
// The fallback takes its path as a parameter for the sake of this test,
// which so runs on every system and not on Linux alone.
func TestTheLinuxFallbackHandsOnTheCountOfLinesPassedOver(t *testing.T) {
	forbidden := errors.New("netlink is forbidden in this test")
	path := filepath.Join(t.TempDir(), "arp")
	table := procARPHeading + procARPLineBefore + unreadableProcARPLines["not an address"] +
		unreadableProcARPLines["too few columns"] + procARPLineAfter
	if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, unread, err := procARPFallback(path, forbidden)
	if err != nil || len(entries) != 2 {
		t.Fatalf("%v with %d entries, want the 2 lines that can be read", err, len(entries))
	}
	if unread != 2 {
		t.Errorf("the fallback reports %d line(s) passed over, want the 2 the reader counted", unread)
	}

	entries, unread, err = procARPFallback(filepath.Join(t.TempDir(), "missing"), forbidden)
	if !errors.Is(err, forbidden) || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v, want one that gives the reason netlink failed and the reason the file did", err)
	}
	if len(entries) != 0 || unread != 0 {
		t.Errorf("a table that could not be read came back with %d entries and %d line(s) passed over", len(entries), unread)
	}
}
