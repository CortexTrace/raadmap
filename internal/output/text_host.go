package output

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/colour"
)

// This file writes what the text report says about one address as a whole:
// its names, whether it answered, the ports its table leaves out and its
// operating system.

// host writes everything about one address.
func (t *textReport) host(h hostReport) {
	t.blank()
	t.parts(0, styled(colour.Heading, hostHeading), styled(colour.Host, hostTitle(h.Host)))
	t.paragraph(0, hostStatus(t.report.Scan, h, t.opts.Reasons))
	if h.Unfinished {
		t.hangingIn(0, colour.Note, "Unfinished: ", unfinishedNote)
	}
	if h.Wait != nil && (t.opts.Reasons || t.opts.Detail == DetailFull) {
		t.labelled(0, "Answer wait: ", answerWaitText(*h.Wait, triedTCP(t.report), triedUDP(t.report)))
	}
	if names, omitted := boundedList(h.ReverseNames, t.opts.listLimit(), textFieldLimit); len(names) > 0 {
		t.labelled(0, "Reverse names: ", listText(names, omitted))
	}
	t.neighbour(h)
	t.notShown(h)
	t.table(h)
	t.operatingSystem(h)
	t.route(h)
	t.honeypot(h)
}

// hostHeading opens the report of one address; the address follows it.
const hostHeading = "Scan report for "

// unfinishedNote explains an address the scan was not done with.
const unfinishedNote = "the scan was stopped before it was done with this address, so what is reported of it may be incomplete"

// The rule of the answer wait, as the report states it after the figures.
// The tries of a TCP port adapt by default; those of a UDP port wait the
// whole timeout unless a bound of the adaptive wait was given. A sentence
// is written for each transport the scan tried, then the promise that
// holds for both. The stylesheet for the XML (docs/raadmap.xsl) carries the
// same words.
const (
	// answerWaitTCPRule says which tries of a TCP port are shortened.
	answerWaitTCPRule = "A TCP try is shortened unless it is a port's last or part of a retry sample, which wait the whole timeout."
	// answerWaitUDPRule says when the tries of a UDP port are shortened.
	answerWaitUDPRule = "A UDP try waits the whole timeout unless --initial-rtt-timeout or --min-rtt-timeout was given, " +
		"and even then the last try with each request does; a further try after a pause, " +
		"made only to draw an error report the host held back, is shortened."
	// answerWaitPromise is what the rule guarantees, whatever the transport.
	answerWaitPromise = "No port is taken to give no answer before one of its tries waited the whole timeout."
)

// answerWaitText says how long a shortened try of a port of an address was
// waited for and what that was worked out from, then which tries wait the
// whole timeout instead, for the transports the scan tried (tcp, udp).
func answerWaitText(w AnswerWait, tcp, udp bool) string {
	text := fmt.Sprintf("%s for a shortened try (smoothed round trip %s, variance %s, from %d %s).",
		latencyText(w.TimeoutMS), latencyText(w.SmoothedMS), latencyText(w.VarianceMS), w.Samples, plural(w.Samples, "answer", "answers"))
	if tcp {
		text += " " + answerWaitTCPRule
	}
	if udp {
		text += " " + answerWaitUDPRule
	}
	return text + " " + answerWaitPromise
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
func hostStatus(scan string, h hostReport, reasons bool) string {
	if !h.Up {
		status := "Host did not answer."
		switch silent := h.unanswered(); {
		case silent > 0 && (h.UDP != nil || h.SCTP != nil || h.Protocols != nil):
			status = fmt.Sprintf("Host did not answer: none of the %d %s tried drew an answer from it.",
				silent, plural(silent, "port", "ports"))
		case silent > 0:
			status = fmt.Sprintf("Host did not answer: none of the %d %s tried %s.",
				silent, plural(silent, "port", "ports"), wordsOf(scan).silent)
		}
		if heldFromEarlier(h.Neighbour) {
			status += " " + heldNote
		}
		return status
	}
	if h.FoundBy == FoundAssumed {
		return assumedStatus(h)
	}
	status := "Host is up"
	if reasons {
		status += ": " + upReason(scan, h.Host)
	}
	if h.LatencyMS > 0 {
		status += " (" + latencyText(h.LatencyMS) + " median latency)"
	}
	return status + "."
}

// assumedStatus says that an address is up because -Pn said so, and that
// it answered nothing. It is said whether or not reasons were asked for:
// without it, "up" would claim an answer the address never gave.
func assumedStatus(h hostReport) string {
	status := "Host is up because -Pn said so: host discovery was skipped"
	if silent := h.unanswered(); silent > 0 {
		return status + fmt.Sprintf(", and none of the %d %s tried drew an answer from it.", silent, plural(silent, "port", "ports"))
	}
	return status + "."
}

// upReason says what shows that an address is up: a port that accepted a
// connection or answered a SYN, one that refused or reset it, a UDP port
// that answered or was reported closed or, when no port of the scan
// answered, what the address answered host discovery with, or the way the
// device answered local network discovery.
func upReason(scan string, h Host) string {
	words := wordsOf(scan)
	udp, sctp, ip := h.udp(), h.countsOf(ProtocolSCTP), h.countsOf(ProtocolIP)
	switch {
	case h.Open > 0 && words.upByOpen != "":
		return words.upByOpen
	case h.Closed+h.Unfiltered > 0:
		return words.upByClosed
	case udp.Open > 0:
		return "a UDP port answered"
	case udp.Closed > 0:
		return "the host reported a UDP port closed"
	case sctp.Open+sctp.Closed > 0:
		return "an SCTP port answered an INIT"
	case ip.Open > 0:
		return "the host answered in an IP protocol"
	case ip.Closed > 0:
		return "the host reported an IP protocol unreachable"
	}
	if h.FoundBy == FoundAssumed {
		return "-Pn said so"
	}
	if phrase, ok := foundPhrases[[2]string{h.FoundBy, h.FoundReason}]; ok {
		return phrase
	}
	if phrase, ok := answerPhrases[localAnswer(h.Neighbour)]; ok {
		return phrase
	}
	return words.upByClosed
}

// foundPhrases says what an address answered host discovery with, by the
// method and the answer (Host.FoundBy, Host.FoundReason).
var foundPhrases = map[[2]string]string{
	{FoundConnection, ReasonConnected}:     "a discovery port accepted a connection",
	{FoundConnection, ReasonRefused}:       "a discovery port refused a connection",
	{FoundSYN, ReasonSynAck}:               "a discovery port answered a SYN with a SYN-ACK",
	{FoundSYN, ReasonReset}:                "a discovery port answered a SYN with a reset",
	{FoundACK, ReasonReset}:                "a port answered an ACK with a reset",
	{FoundUDP, ReasonUDPResponse}:          "a UDP port answered a datagram",
	{FoundUDP, ReasonPortUnreachable}:      "the host reported a UDP port closed",
	{FoundSCTP, ReasonInitAck}:             "an SCTP port answered an INIT with an INIT-ACK",
	{FoundSCTP, ReasonAbort}:               "an SCTP port answered an INIT with an ABORT",
	{FoundEcho, ReasonEchoReply}:           "it answered an echo request",
	{FoundTimestamp, ReasonTimestampReply}: "it answered a timestamp request",
	{FoundMask, ReasonMaskReply}:           "it answered an address mask request",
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

// hiddenReason says why ports of a transport in a state are in it, in the
// words of the Reason constants.
func hiddenReason(scan, state, protocol string) string {
	if state == StateFiltered && (protocol == ProtocolTCP || protocol == ProtocolSCTP) {
		return ReasonNoAnswer + " or " + ReasonUnreachable
	}
	return stateReason(scan, state, protocol)
}

// notTestedNote explains ports that have no outcome.
const notTestedNote = "the scan skipped this address or stopped before it reached them"

// notShown says how many of the address's ports the table leaves out, by
// state, and why they are in that state; then how many were never tried.
func (t *textReport) notShown(h hostReport) {
	t.notListed(h)
	var untested []string
	for _, protocol := range lanes {
		if n := h.untestedOf(protocol); n > 0 {
			untested = append(untested, fmt.Sprintf("%d %s %s", n, protocol, unitOf(protocol, n)))
		}
	}
	if len(untested) > 0 {
		t.labelled(0, "Not tested: ", fmt.Sprintf("%s (%s)", strings.Join(untested, ", "), notTestedNote))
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
		t.line(0, fmt.Sprintf("All %d scanned %s %s are %s (%s).", only.Count, only.Protocol, unitOf(only.Protocol, only.Count), only.State,
			h.hiddenWhy(t.report.Scan, only)))
		return
	}
	parts := make([]string, len(hidden))
	for i, group := range hidden {
		parts[i] = fmt.Sprintf("%d %s %s %s (%s)", group.Count, group.State, group.Protocol,
			unitOf(group.Protocol, group.Count), h.hiddenWhy(t.report.Scan, group))
	}
	t.labelled(0, "Not shown: ", strings.Join(parts, ", "))
}

// operatingSystem writes what the address's services state about its
// operating system, and the identifiers for it.
func (t *textReport) operatingSystem(h hostReport) {
	if len(h.OS) == 0 && len(h.OSCPE) == 0 {
		return
	}
	t.blank()
	if names, omitted := boundedList(h.OS, t.opts.listLimit(), textFieldLimit); len(names) > 0 {
		t.labelled(0, "Operating system: ", listText(names, omitted)+" (as the host's services state it; not measured)")
	}
	if ids, omitted := boundedList(h.OSCPE, t.opts.listLimit(), textFieldLimit); len(ids) > 0 {
		t.list(portIndent, "Identifiers", ids, omitted)
	}
}
