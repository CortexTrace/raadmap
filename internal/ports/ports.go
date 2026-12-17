// Package ports parses port expressions such as "22,80,8000-8100,top100"
// into sorted lists of unique ports, one for TCP and one for UDP.
//
// An expression is a list of items separated by commas. An item is:
//
//   - a port number (22)
//   - a range (8000-8100); either end may be left out, so "-1024" is ports
//     1 to 1024, "60000-" is 60000 to 65535 and "-" alone is every port
//   - a named set: top100, top1000, any topN (the N most common ports by
//     RaadMap's own ranking) or all
//
// An item may carry the prefix "T:" to say it is a TCP port or "U:" to say
// it is a UDP port. A prefix holds for its own item and for the items after
// it, until another prefix: "U:53,161,T:22" is UDP ports 53 and 161 and TCP
// port 22. An item before any prefix is for every transport the run scans.
// The prefix "S:" (SCTP) is refused: RaadMap does not scan SCTP.
//
// Parse reads an expression for an option that takes TCP ports only;
// ParseSelection reads one that may name both transports (see udp.go for
// the UDP sets).
package ports

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
)

// Port limits, the same for TCP and UDP.
const (
	MinPort = 1
	MaxPort = 65535
)

// FastCount is the size of the fast set: the hundred most common ports of a
// transport.
const FastCount = 100

// Names of the predefined sets.
const (
	SetTop100  = "top100"
	SetTop1000 = "top1000"
	SetAll     = "all"
	// setTopPrefix begins the name of a set of the N most common ports.
	setTopPrefix = "top"
)

// Prefixes an item may carry to name its transport.
const (
	prefixTCP  = "t:"
	prefixUDP  = "u:"
	prefixSCTP = "s:"
)

// rangeSeparator joins the two ends of a range.
const rangeSeparator = "-"

// Top100 returns RaadMap's 100-port set in ascending order.
func Top100() []int {
	return sortedUnique(portsOf(top100Ports))
}

// Top1000 returns RaadMap's 1000-port set in ascending order: top100, the
// extra registered services, then System Ports from 1 upward until full.
func Top1000() []int {
	set := make(map[int]bool)
	for _, p := range append(portsOf(top100Ports), portsOf(top1000Extra)...) {
		set[p] = true
	}
	for p := MinPort; p <= systemPortCeiling && len(set) < top1000Size; p++ {
		set[p] = true
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// Reason explains why a port is in the named sets, or returns "" if it is
// only there as a System Port filler or not at all.
func Reason(port int) string {
	for _, list := range [][]knownPort{top100Ports, top1000Extra} {
		for _, kp := range list {
			if kp.Port == port {
				return kp.Reason
			}
		}
	}
	return ""
}

// Parse expands a comma-separated port expression for an option that takes
// TCP ports only. An item that names a UDP port is refused.
func Parse(expr string) ([]int, error) {
	sel, err := ParseSelection(expr)
	if err != nil {
		return nil, err
	}
	if item := sel.firstItem[UDP]; item != "" {
		return nil, fmt.Errorf("%s names a UDP port, and only TCP ports can be given here", output.EchoQuoted(item))
	}
	if item := sel.firstItem[SCTP]; item != "" {
		return nil, fmt.Errorf("%s names an SCTP port, and only TCP ports can be given here", output.EchoQuoted(item))
	}
	return sel.For(TCP), nil
}

// parseItem handles one named set, range or single port of one transport.
// typed is the item as the user wrote it and item the part to read, in
// lower case and without its prefix. Capitals do not matter for what an
// item means; a message about it repeats it as it was typed, whole, which
// is why every function below is handed typed beside the part it reads.
func parseItem(item, typed string, transport Transport) ([]int, error) {
	if set, ok, err := namedSet(item, typed, transport); ok {
		return set, err
	}
	if lo, hi, isRange := strings.Cut(item, rangeSeparator); isRange {
		return parseRange(lo, hi, typed)
	}
	p, err := parsePort(item, typed)
	if err != nil {
		return nil, err
	}
	return []int{p}, nil
}

// namedSet returns the ports of a named set. ok is false when item is not
// the name of a set.
func namedSet(item, typed string, transport Transport) (set []int, ok bool, err error) {
	if item == SetAll {
		return portRange(MinPort, MaxPort), true, nil
	}
	count, isTop := strings.CutPrefix(item, setTopPrefix)
	if !isTop {
		return nil, false, nil
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < MinPort || n > MaxPort {
		return nil, true, fmt.Errorf("%s is not a port set: after %q comes a number from %d to %d", output.EchoQuoted(typed), setTopPrefix, MinPort, MaxPort)
	}
	return TopOf(transport, n), true, nil
}

// parseRange expands "lo-hi". A missing end stands for the lowest or the
// highest port.
func parseRange(lo, hi, typed string) ([]int, error) {
	start, end := MinPort, MaxPort
	var err error
	if lo != "" {
		if start, err = parsePort(lo, typed); err != nil {
			return nil, err
		}
	}
	if hi != "" {
		if end, err = parsePort(hi, typed); err != nil {
			return nil, err
		}
	}
	if end < start {
		return nil, fmt.Errorf("port range %s runs backwards", output.EchoQuoted(typed))
	}
	return portRange(start, end), nil
}

// parsePort reads one port number, which is an item or one end of a range,
// and checks its bounds.
func parsePort(text, typed string) (int, error) {
	p, err := strconv.Atoi(text)
	if err != nil {
		return 0, fmt.Errorf("%s is not a port number, a range or a named set (%s, %s, %sN, %s)", output.EchoQuoted(typed), SetTop100, SetTop1000, setTopPrefix, SetAll)
	}
	if p < MinPort || p > MaxPort {
		return 0, fmt.Errorf("port %d is outside %d-%d", p, MinPort, MaxPort)
	}
	return p, nil
}

// Exclude returns list without the ports in excluded. Both must be sorted
// in ascending order, as Parse returns them.
func Exclude(list, excluded []int) []int {
	out := make([]int, 0, len(list))
	for _, p := range list {
		if _, found := slices.BinarySearch(excluded, p); !found {
			out = append(out, p)
		}
	}
	return out
}

// portRange lists every port from start to end inclusive.
func portRange(start, end int) []int {
	out := make([]int, 0, end-start+1)
	for p := start; p <= end; p++ {
		out = append(out, p)
	}
	return out
}

// portsOf extracts the port numbers from a known-port table.
func portsOf(list []knownPort) []int {
	out := make([]int, len(list))
	for i, kp := range list {
		out[i] = kp.Port
	}
	return out
}

// sortedUnique sorts and removes duplicates.
func sortedUnique(in []int) []int {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}
