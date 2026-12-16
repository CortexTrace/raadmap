package discover

import (
	"fmt"
	"strconv"
	"strings"
)

// This file reads the Linux setting that says which groups may send echo
// requests without privileges, net.ipv4.ping_group_range (icmp(7)). It only
// parses text, so it is tested on every system; echo_linux.go reads the
// setting.

// pingRange is the setting: the lowest and the highest group admitted. The
// kernel's own default, "1 0", admits nobody.
type pingRange struct {
	low, high int
}

// parsePingRange reads the text of the setting: two group numbers.
func parsePingRange(setting string) (pingRange, error) {
	fields := strings.Fields(setting)
	if len(fields) != 2 {
		return pingRange{}, fmt.Errorf("the echo group range %q is not two numbers", strings.TrimSpace(setting))
	}
	low, errLow := strconv.Atoi(fields[0])
	high, errHigh := strconv.Atoi(fields[1])
	if errLow != nil || errHigh != nil {
		return pingRange{}, fmt.Errorf("the echo group range %q is not two numbers", strings.TrimSpace(setting))
	}
	return pingRange{low: low, high: high}, nil
}

// admits reports whether a process in the given groups may send echo
// requests.
func (r pingRange) admits(groups []int) bool {
	for _, group := range groups {
		if group >= r.low && group <= r.high {
			return true
		}
	}
	return false
}

// String writes the range as the setting does.
func (r pingRange) String() string {
	return fmt.Sprintf("%d %d", r.low, r.high)
}
