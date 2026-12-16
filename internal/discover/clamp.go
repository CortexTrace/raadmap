package discover

import (
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file bounds what the optional lookups may put into a report. A
// device chooses what it calls itself, and the registry of makers is a file
// somebody downloaded, so neither may make a report as large as it likes.
// The readable report bounds what it prints for itself; the formats other
// programs read write every value in full, so the bound is set here, where
// the values enter, and holds for every format alike.

// Limits on what a lookup may add to one device.
const (
	// neighbourFieldLimit is the most bytes kept of one value. No name a
	// device can be asked for is longer: a domain name is at most 255
	// octets (RFC 1035 section 2.3.4).
	neighbourFieldLimit = 255
	// neighbourListLimit is the most names, and the most announced
	// services, kept for one device.
	neighbourListLimit = 64
)

// clampNeighbour cuts every value a lookup supplied down to the limits
// above. What is cut is dropped without a mark: the report writers already
// treat these values as untrusted text and say where they shorten one.
func clampNeighbour(n *output.Neighbour) {
	n.Vendor = clampText(n.Vendor)
	n.Maker = clampText(n.Maker)
	n.Model = clampText(n.Model)
	n.Workgroup = clampText(n.Workgroup)
	n.Names = n.Names[:min(len(n.Names), neighbourListLimit)]
	for i := range n.Names {
		n.Names[i].Name = clampText(n.Names[i].Name)
		n.Names[i].Source = clampText(n.Names[i].Source)
	}
	n.Services = n.Services[:min(len(n.Services), neighbourListLimit)]
	for i := range n.Services {
		n.Services[i] = clampText(n.Services[i])
	}
}

// clampText returns at most neighbourFieldLimit bytes of s, cut between
// two characters so that text which was valid UTF-8 stays so.
func clampText(s string) string {
	if len(s) <= neighbourFieldLimit {
		return s
	}
	cut := neighbourFieldLimit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
