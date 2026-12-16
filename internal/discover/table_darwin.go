//go:build darwin

package discover

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"time"
)

// This file reads, on macOS, when an IPv4 neighbour entry was last
// confirmed. The system stamps each entry with the moment it expires, which
// is the moment it was last confirmed plus the lifetime of an entry
// (arp(4): net.link.ether.inet.max_age), so the confirmation is the expiry
// less that lifetime. We observed on macOS 15 that the expiry of an entry
// in use moves forward as the device is heard from, and that of an idle
// one stays put.

// Where a routing message holds the expiry of its route: rtm_rmx.rmx_expire
// in struct rt_msghdr, a 32-bit count of seconds since 1970 (route(4),
// <net/route.h>).
const (
	routeExpiryAt   = 48
	routeExpirySize = 4
)

// maxAgeSetting names the lifetime of an IPv4 neighbour entry, in seconds.
const maxAgeSetting = "net.link.ether.inet.max_age"

// ownAddressFlag marks, in the table, an address that is this machine's
// own (route(4), RTF_LOCAL): the table lists those beside its neighbours.
const ownAddressFlag = syscall.RTF_LOCAL

// systemConfirmed returns the function that dates the entries of this
// machine's table. When the lifetime of an entry cannot be read, no entry
// is dated and the sweep compares the table before and after instead.
func systemConfirmed() confirmedFunc {
	seconds, err := syscall.SysctlUint32(maxAgeSetting)
	if err != nil || seconds == 0 {
		return func([]byte, netip.Addr) time.Time { return time.Time{} }
	}
	return confirmedFromExpiry(time.Duration(seconds) * time.Second)
}

// confirmedFromExpiry dates an IPv4 entry from its expiry and the lifetime
// of an entry. An entry with no expiry, and every IPv6 entry (whose expiry
// the system does not give this way), is left undated.
func confirmedFromExpiry(lifetime time.Duration) confirmedFunc {
	return func(message []byte, addr netip.Addr) time.Time {
		if !addr.Is4() || len(message) < routeExpiryAt+routeExpirySize {
			return time.Time{}
		}
		expiry := int64(int32(binary.NativeEndian.Uint32(message[routeExpiryAt:])))
		if expiry == 0 {
			return time.Time{}
		}
		return time.Unix(expiry, 0).Add(-lifetime)
	}
}
