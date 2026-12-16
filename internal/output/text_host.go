package output

import (
	"fmt"
	"strconv"
	"strings"
)

// This file writes what the text report says about one address as a whole:
// its names, whether it answered, the ports its table leaves out and its
// operating system.

// host writes everything about one address.
func (t *textReport) host(h hostReport) {
	t.blank()
	t.line(0, "Scan report for "+hostTitle(h.Host))
	t.paragraph(0, hostStatus(h, t.opts.Reasons))
	if names, omitted := boundedList(h.ReverseNames, t.opts.listLimit(), textFieldLimit); len(names) > 0 {
		t.hanging(0, "Reverse names: ", listText(names, omitted))
	}
	t.neighbour(h)
	t.notShown(h)
	t.table(h)
	t.operatingSystem(h)
}

// hostTitle names an address: the name the operator gave with the address in
// brackets, or the address alone.
func hostTitle(h Host) string {
	address := bounded(h.IP, textShortLimit*2)
	if h.Name == "" || h.Name == h.IP {
		return address
	}
	return bounded(h.Name, textFieldLimit) + " (" + address + ")"
}

// hostStatus says whether the address answered and how quickly and, when
// reasons are asked for, what shows that it is up. An address that did not
// answer always says why it is counted so, and says as well when the
// operating system still held its hardware address from before the scan.
func hostStatus(h hostReport, reasons bool) string {
	if !h.Up {
		status := "Host did not answer."
		if h.Filtered > 0 {
			status = fmt.Sprintf("Host did not answer: none of the %d %s tried accepted or refused a connection.",
				h.Filtered, plural(h.Filtered, "port", "ports"))
		}
		if heldFromEarlier(h.Neighbour) {
			status += " " + heldNote
		}
		return status
	}
	status := "Host is up"
	if reasons {
		status += ": " + upReason(h.Host)
	}
	if h.LatencyMS > 0 {
		status += " (" + latencyText(h.LatencyMS) + " median latency)"
	}
	return status + "."
}

// upReason says what shows that an address is up: a port that accepted a
// connection, one that refused it or, when no port of the scan answered,
// the way the device answered local network discovery.
func upReason(h Host) string {
	switch {
	case h.Open > 0:
		return "a port accepted a connection"
	case h.Closed > 0:
		return "a port refused a connection"
	}
	if phrase, ok := answerPhrases[localAnswer(h.Neighbour)]; ok {
		return phrase
	}
	return "a port refused a connection"
}

// Precision of a printed latency.
const (
	// coarseLatencyMS is the latency from which whole milliseconds are enough.
	coarseLatencyMS = 100
	// latencyDigits is how many significant digits a shorter latency keeps,
	// so one of a few microseconds on the local machine is not printed as
	// zero.
	latencyDigits = 3
)

// latencyText writes a latency in milliseconds: whole milliseconds from
// coarseLatencyMS, and latencyDigits significant digits below it, for example
// "120 ms", "5.54 ms", "0.42 ms" and "0.004 ms".
func latencyText(ms float64) string {
	if ms >= coarseLatencyMS {
		return fmt.Sprintf("%.0f ms", ms)
	}
	return strconv.FormatFloat(ms, 'g', latencyDigits, 64) + " ms"
}

// hiddenReason says why ports in a state are in it, in the words of the
// Reason constants.
func hiddenReason(state string) string {
	switch state {
	case StateClosed:
		return ReasonRefused
	case StateFiltered:
		return ReasonNoAnswer + " or " + ReasonUnreachable
	default:
		return ReasonConnected
	}
}

// notTestedNote explains ports that have no outcome.
const notTestedNote = "the scan skipped this address or stopped before it reached them"

// notShown says how many of the address's ports the table leaves out, by
// state, and why they are in that state; then how many were never tried.
func (t *textReport) notShown(h hostReport) {
	t.notListed(h)
	if h.Untested > 0 {
		t.hanging(0, "Not tested: ", fmt.Sprintf("%d %s %s (%s)", h.Untested, ProtocolTCP,
			plural(h.Untested, "port", "ports"), notTestedNote))
	}
}

// notListed writes the line that counts the ports with an outcome and no row
// in the table.
func (t *textReport) notListed(h hostReport) {
	hidden := h.hidden()
	if len(hidden) == 0 {
		return
	}
	if h.Up && len(h.Records) == 0 && len(hidden) == 1 && hidden[0].Count > 1 {
		only := hidden[0]
		t.line(0, fmt.Sprintf("All %d scanned %s ports are %s (%s).", only.Count, ProtocolTCP, only.State, hiddenReason(only.State)))
		return
	}
	parts := make([]string, len(hidden))
	for i, group := range hidden {
		parts[i] = fmt.Sprintf("%d %s %s %s (%s)", group.Count, group.State, ProtocolTCP,
			plural(group.Count, "port", "ports"), hiddenReason(group.State))
	}
	t.hanging(0, "Not shown: ", strings.Join(parts, ", "))
}

// operatingSystem writes what the address's services state about its
// operating system, and the identifiers for it.
func (t *textReport) operatingSystem(h hostReport) {
	if len(h.OS) == 0 && len(h.OSCPE) == 0 {
		return
	}
	t.blank()
	if names, omitted := boundedList(h.OS, t.opts.listLimit(), textFieldLimit); len(names) > 0 {
		t.hanging(0, "Operating system: ", listText(names, omitted)+" (as the host's services state it; not measured)")
	}
	if ids, omitted := boundedList(h.OSCPE, t.opts.listLimit(), textFieldLimit); len(ids) > 0 {
		t.list(portIndent, "Identifiers", ids, omitted)
	}
}
