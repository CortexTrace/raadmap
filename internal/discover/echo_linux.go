//go:build linux

package discover

import (
	"fmt"
	"os"
)

// pingRangePath is where Linux shows which groups may send echo requests
// without privileges.
const pingRangePath = "/proc/sys/net/ipv4/ping_group_range"

// explainEcho says why this system refused to open a socket for echo
// requests. On Linux the usual reason is that the process's groups are
// outside net.ipv4.ping_group_range, which an administrator sets.
func explainEcho(err error) error {
	setting, readErr := os.ReadFile(pingRangePath)
	if readErr != nil {
		return fmt.Errorf("this system does not let the process send echo requests without privileges: %w", err)
	}
	allowed, parseErr := parsePingRange(string(setting))
	if parseErr != nil {
		return fmt.Errorf("this system does not let the process send echo requests without privileges: %w", err)
	}
	groups, _ := os.Getgroups()
	groups = append(groups, os.Getegid())
	if allowed.admits(groups) {
		return fmt.Errorf("this system refused a socket for echo requests although net.ipv4.ping_group_range (%s) admits this user: %w", allowed, err)
	}
	return fmt.Errorf("this system lets only the groups in net.ipv4.ping_group_range (%s) send echo requests without privileges, "+
		"and this user is in none of them; an administrator can widen the range", allowed)
}

// echoIDChecked reports whether a reply's identifier must match the one
// sent. Linux rewrites the identifier of every request sent through an
// unprivileged socket and delivers only the replies that carry it, so there
// is nothing to compare.
const echoIDChecked = false
