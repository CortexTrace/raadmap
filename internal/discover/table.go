package discover

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file describes the operating system's neighbour table: the hardware
// address it has resolved for each device on the attached networks (ARP for
// IPv4, RFC 826; neighbour discovery for IPv6, RFC 4861). Reading it needs
// no privileges. The readers themselves are in the table_*.go files, one
// per family of operating systems.

// recentConfirmation is how long before a sweep the system may have last
// confirmed a hardware address for the device still to count as answering
// now. A device confirmed within the minute is there; one last heard from
// twenty minutes ago may have left, and is reported as held from earlier.
const recentConfirmation = time.Minute

// Entry is one row of the neighbour table.
type Entry struct {
	// Addr is the device's address, with its zone when it is link-local.
	Addr netip.Addr
	// Hardware is the device's link-layer address; empty while the system
	// is still resolving it, or after resolution failed.
	Hardware net.HardwareAddr
	// Interface names the local interface the device is reached through.
	Interface string
	// Confirmed is when the system last confirmed Hardware for the device;
	// zero when the system does not say.
	Confirmed time.Time
	// Permanent marks an entry an administrator set by hand, which is no
	// evidence that the device is there.
	Permanent bool
	// Verifying marks an entry whose Hardware the system is checking at
	// this moment: it will soon be confirmed or dropped.
	Verifying bool
}

// Complete reports whether the system has resolved a hardware address.
func (e Entry) Complete() bool {
	return len(e.Hardware) > 0
}

// groupBit is the bit of a hardware address's first byte that marks a group
// address: a multicast address, or the broadcast address, which is all ones
// (IEEE 802, the individual/group bit).
const groupBit = 0x01

// Group reports whether the row's hardware address is a group address. A
// system keeps such rows for the multicast and broadcast addresses of a
// network (224.0.0.251, the network's broadcast address, ff02::1). They are
// well read, but no device holds one, and a maker can never be named for
// one.
func (e Entry) Group() bool {
	return len(e.Hardware) > 0 && e.Hardware[0]&groupBit != 0
}

// devicesOnly returns the rows of a table without those whose hardware
// address is a group address. Such a row stands for many machines or for
// none, so discovery reports no device from it: not as found, and not as
// held from before the scan. The rows kept are in their order.
func devicesOnly(entries []Entry) []Entry {
	kept := entries[:0:0]
	for _, entry := range entries {
		if !entry.Group() {
			kept = append(kept, entry)
		}
	}
	return kept
}

// errNoTableReader is what a reading of the neighbour table returns on a
// system this build has no reader for.
var errNoTableReader = errors.New("reading the neighbour table is not implemented on this system yet")

// tableReader reads the neighbour table. unread counts the rows the system
// handed over that the reader could not make sense of: they are passed
// over, and the rows that were read are returned all the same, so one row
// in a form this build does not know never hides the others. The system's
// reader is systemTable; tests supply their own.
type tableReader func(ctx context.Context) (entries []Entry, unread int, err error)

// TableReading says how an Engine's readings of the neighbour table went,
// taken together. A run reads the table many times, and its report has to
// say once whether a reading came back short: a device the table would have
// shown is then found by its other answers or not at all.
//
// A reading that failed is kept by who made it, because what it cost
// depends on that: a sweep that could not read the table found devices by
// their answers alone, and the search for IPv6 devices went without the
// devices the system already knew of. A failure of one says nothing of the
// other, and the report must not say it does.
type TableReading struct {
	// SweepFailure is why a sweep could not read the table, the first time
	// one could not. It is nil when every reading the sweeps made
	// succeeded, or they made none.
	SweepFailure error
	// SearchFailure is why the search for IPv6 devices (Engine.Multicast)
	// could not read the table, the first time it could not. It is nil
	// when its reading succeeded, or no search was made.
	SearchFailure error
	// UnreadRows is the most rows that any one reading passed over because
	// they were in a form the reader could not make sense of. It is zero
	// when every reading that succeeded read every row. It is a lower
	// bound of the rows that could not be read: readings are not added
	// up, since most of them pass over the same rows.
	UnreadRows int
}

// Caveats returns what the report of a run has to say of these readings, in
// the report's own type: that rows were passed over, that a sweep could not
// read the table, that the search for IPv6 devices could not, any of them
// together, or nothing when every reading was whole. The sentences are the
// ones the Engine noted while it ran.
func (r TableReading) Caveats() []output.Caveat {
	var caveats []output.Caveat
	if r.UnreadRows > 0 {
		caveats = append(caveats, output.NeighbourTablePartial(r.UnreadRows))
	}
	if r.SweepFailure != nil {
		caveats = append(caveats, output.NeighbourTableUnread(r.SweepFailure.Error()))
	}
	if r.SearchFailure != nil {
		caveats = append(caveats, output.IPv6SearchTableUnread(r.SearchFailure.Error()))
	}
	return caveats
}

// snapshot is the neighbour table at one moment, by address.
type snapshot map[netip.Addr]Entry

// newSnapshot indexes the rows of a table. When the table lists an address
// twice the complete row wins.
func newSnapshot(entries []Entry) snapshot {
	s := make(snapshot, len(entries))
	for _, e := range entries {
		if held, seen := s[e.Addr]; seen && held.Complete() && !e.Complete() {
			continue
		}
		s[e.Addr] = e
	}
	return s
}

// answered reports whether an entry shows that its device answered address
// resolution during the sweep that began at start, or within
// recentConfirmation before it. before is the table as it stood when the
// sweep began: where the system does not say when it confirmed an entry, an
// entry that was not there, or held another hardware address, was resolved
// during the sweep.
func (e Entry) answered(start time.Time, before snapshot) bool {
	if !e.Complete() || e.Permanent {
		return false
	}
	if !e.Confirmed.IsZero() {
		return !e.Confirmed.Before(start.Add(-recentConfirmation))
	}
	old, held := before[e.Addr]
	return !held || !old.Complete() || !bytes.Equal(old.Hardware, e.Hardware)
}
