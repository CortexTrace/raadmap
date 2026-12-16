package output

import (
	"slices"
	"strconv"
	"strings"
)

// rangeMark joins the first and last port of a run of consecutive ports.
const rangeMark = "-"

// compactRanges writes a set of port numbers as ascending ranges, for example
// "1-21,23-79,443". Ports may be given in any order and more than once.
func compactRanges(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	sorted := slices.Clone(ports)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	var parts []string
	first, last := sorted[0], sorted[0]
	for _, port := range sorted[1:] {
		if port == last+1 {
			last = port
			continue
		}
		parts = append(parts, rangeText(first, last))
		first, last = port, port
	}
	return strings.Join(append(parts, rangeText(first, last)), ",")
}

// rangeText writes one run of consecutive ports: a single number, or the
// first and last joined by a hyphen.
func rangeText(first, last int) string {
	if first == last {
		return strconv.Itoa(first)
	}
	return strconv.Itoa(first) + rangeMark + strconv.Itoa(last)
}

// without returns the ports of all that are not in listed.
func without(all, listed []int) []int {
	skip := make(map[int]bool, len(listed))
	for _, port := range listed {
		skip[port] = true
	}
	var rest []int
	for _, port := range all {
		if !skip[port] {
			rest = append(rest, port)
		}
	}
	return rest
}
