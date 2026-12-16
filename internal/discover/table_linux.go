//go:build linux

package discover

import (
	"context"
	"encoding/binary"
	"syscall"
	"time"
)

// procARPPath is where Linux shows its IPv4 neighbour table as text.
const procARPPath = "/proc/net/arp"

// systemTable reads the neighbour table of this machine. It asks the
// kernel over netlink, which lists IPv4 and IPv6 and says how fresh each
// entry is, and falls back to /proc/net/arp, IPv4 only, when netlink is
// not to be had (some sandboxes forbid it). Neither needs privileges.
//
// unread counts the lines of /proc/net/arp that could not be read and were
// passed over (see procARPFallback and parseProcARP). The netlink reader
// counts none: it takes from each message what it knows and leaves out a
// message that describes no device.
func systemTable(_ context.Context) (entries []Entry, unread int, err error) {
	dump, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_UNSPEC)
	if err != nil {
		return procARPFallback(procARPPath, err)
	}
	entries, err = parseNeighbourDump(dump, binary.NativeEndian, time.Now(), interfaceName)
	return entries, 0, err
}

// tableSupported reports that this system has a neighbour table reader.
const tableSupported = true
