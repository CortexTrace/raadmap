//go:build dragonfly || freebsd || netbsd || openbsd

package discover

import (
	"net/netip"
	"time"
)

// systemConfirmed returns the function that dates the entries of this
// machine's table. On these systems no entry is dated: the sweep compares
// the table before and after it instead, so a device whose hardware address
// was resolved during the sweep is found and one known from earlier is
// reported as held.
func systemConfirmed() confirmedFunc {
	return func([]byte, netip.Addr) time.Time { return time.Time{} }
}

// ownAddressFlag would mark this machine's own addresses in the table. No
// flag is relied on here: the sweep itself never asks about an address of
// this machine.
const ownAddressFlag = 0
