package discover

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// This file reads Linux's /proc/net/arp, the IPv4 neighbour table as text
// (proc(5)). It is the fallback when the netlink table cannot be read: it
// lists IPv4 only and does not say how fresh an entry is.

// Layout of /proc/net/arp: one heading line, then one line per entry with
// these columns, separated by spaces.
const (
	// procARPHeadingLine is the number of the line that names the columns.
	procARPHeadingLine    = 1
	procARPColumns        = 6
	procARPAddressColumn  = 0
	procARPFlagsColumn    = 2
	procARPHardwareColumn = 3
	procARPDeviceColumn   = 5
)

// Flags of an entry, from the kernel's ARP flag values (arp(7)).
const (
	// procARPComplete marks an entry whose hardware address is resolved.
	procARPComplete = 0x2
	// procARPPermanent marks an entry set by hand.
	procARPPermanent = 0x4
)

// procARPFallback reads the IPv4 neighbour table from the text file at path
// (/proc/net/arp on a real system), for a machine whose netlink table could
// not be had for the reason netlinkErr. It hands on what readProcARP found:
// the entries and unread, the count of lines that were passed over, which
// the caller must be told so that the person running the scan is. When the
// file cannot be read either, the error gives both reasons.
//
// The path is a parameter so that a test on any system can read a table of
// its own making through the very code a Linux machine uses.
func procARPFallback(path string, netlinkErr error) (entries []Entry, unread int, err error) {
	entries, unread, err = readProcARP(path)
	if err != nil {
		return nil, 0, fmt.Errorf("cannot read the neighbour table: netlink: %w; %s: %w", netlinkErr, path, err)
	}
	return entries, unread, nil
}

// readProcARP opens a file in the form of /proc/net/arp and reads it (see
// parseProcARP for what unread counts and what is an error).
func readProcARP(path string) (entries []Entry, unread int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	return parseProcARP(f)
}

// parseProcARP reads the text of /proc/net/arp. A line it cannot read is
// passed over, and unread counts those: every entry is a line of its own,
// so the lines after a faulty one can still be read, and one line in a form
// this build does not know must not hide every other device. A line is read
// whole or left out; nothing is guessed from half of one.
//
// A table of which no line at all could be read is still an error: that is
// not a table with a fault in it but one this build cannot read, which the
// caller needs to be told plainly. A table with no entry in it is no error.
func parseProcARP(r io.Reader) (entries []Entry, unread int, err error) {
	var firstFault error
	lines := bufio.NewScanner(r)
	for n := 1; lines.Scan(); n++ {
		fields := strings.Fields(lines.Text())
		if n == procARPHeadingLine || len(fields) == 0 {
			continue
		}
		entry, err := parseProcARPLine(fields)
		if err != nil {
			unread++
			if firstFault == nil {
				firstFault = fmt.Errorf("line %d: %w", n, err)
			}
			continue
		}
		entries = append(entries, entry)
	}
	if err := lines.Err(); err != nil {
		return nil, 0, err
	}
	if unread > 0 && len(entries) == 0 {
		return nil, 0, fmt.Errorf("none of its %d line(s) could be read: %w", unread, firstFault)
	}
	return entries, unread, nil
}

// parseProcARPLine reads the columns of one entry.
func parseProcARPLine(fields []string) (Entry, error) {
	if len(fields) < procARPColumns {
		return Entry{}, fmt.Errorf("%d columns, want %d", len(fields), procARPColumns)
	}
	addr, err := netip.ParseAddr(fields[procARPAddressColumn])
	if err != nil {
		return Entry{}, fmt.Errorf("address %q: %w", fields[procARPAddressColumn], err)
	}
	flags, err := strconv.ParseUint(fields[procARPFlagsColumn], 0, 32)
	if err != nil {
		return Entry{}, fmt.Errorf("flags %q: %w", fields[procARPFlagsColumn], err)
	}
	entry := Entry{Addr: addr, Interface: fields[procARPDeviceColumn], Permanent: flags&procARPPermanent != 0}
	if flags&procARPComplete == 0 {
		return entry, nil
	}
	if entry.Hardware, err = net.ParseMAC(fields[procARPHardwareColumn]); err != nil {
		return Entry{}, fmt.Errorf("hardware address %q: %w", fields[procARPHardwareColumn], err)
	}
	return entry, nil
}
