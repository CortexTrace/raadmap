package output

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// This file builds the XML report from a Report; xml_types.go and
// xml_detail.go hold the types it fills.

// Fixed values of the XML layout: the names readers of scan results expect
// (see xml_types.go).
const (
	// xmlRootName is the name of the root element, repeated in the document
	// type line.
	xmlRootName = "nmaprun"
	// xmlScannerName names RaadMap as the scanner.
	xmlScannerName = "raadmap"
	// xmlLayoutVersion is the version of the layout the document follows.
	xmlLayoutVersion = "1.05"
	// xmlScanTypeUDP is RaadMap's UDP scan method; the TCP one is the
	// report's scan type (scanTypeOf).
	xmlScanTypeUDP = "udp"
	// xmlTimeLayout writes a moment in words.
	xmlTimeLayout = time.ANSIC
	// xmlIndent is the indent of one level of nesting.
	xmlIndent = "  "
	// xmlTunnelTLS marks a service that runs inside TLS.
	xmlTunnelTLS = "ssl"
	// xmlExitSuccess is how a scan that produced a report ended.
	xmlExitSuccess = "success"
	// microsecondsPerMS converts the latency to the unit readers expect.
	microsecondsPerMS = 1000
)

// Host states and name types.
const (
	xmlHostUp   = "up"
	xmlHostDown = "down"
	// xmlNameGiven marks the name the operator gave and xmlNameReverse a name
	// the address resolves back to.
	xmlNameGiven   = "user"
	xmlNameReverse = "PTR"
	// The two address families.
	xmlAddressIPv4 = "ipv4"
	xmlAddressIPv6 = "ipv6"
)

// How a service name was reached, and how far to trust it on the layout's
// scale of 0 to 10.
const (
	// xmlMethodProbed marks a service identified from its own answers.
	xmlMethodProbed = "probed"
	// xmlMethodTable marks a guess from the port number.
	xmlMethodTable = "table"
	xmlConfProbed  = 10
	xmlConfTable   = 3
)

// The words readers of the layout know for why a port is in its state.
const (
	xmlReasonAccepted   = "syn-ack"
	xmlReasonRefused    = "conn-refused"
	xmlReasonNoResponse = "no-response"
	// xmlReasonUDPResponse and xmlReasonPortUnreachable are the words for
	// a UDP port that answered and for one its host reported closed.
	xmlReasonUDPResponse     = "udp-response"
	xmlReasonPortUnreachable = "port-unreach"
	// xmlReasonProtocolResponse and xmlReasonProtocolUnreachable are the
	// words for an IP protocol the host answered in and for one it
	// reported unreachable.
	xmlReasonProtocolResponse    = "proto-response"
	xmlReasonProtocolUnreachable = "proto-unreach"
	// xmlReasonNetUnreachable and xmlReasonHostUnreachable are the words
	// for a port filtered by an ICMP report of an unreachable network or
	// host (IPv4 codes 0 and 1).
	xmlReasonNetUnreachable  = "net-unreach"
	xmlReasonHostUnreachable = "host-unreach"
	// xmlReasonUserSet is the word for an address up because the operator
	// said so (-Pn) rather than because it answered.
	xmlReasonUserSet = "user-set"
)

// xmlReasons maps RaadMap's reasons to the words readers of the layout know.
// A reason with no entry (ReasonUnreachable, ReasonReset) is written in
// RaadMap's word. So is the reason of every ICMP reject whose word in the
// layout is RaadMap's own already (ReasonAdminProhibited,
// ReasonNetProhibited, ReasonHostProhibited); a reject is named from its
// code (UnreachableReason) before it reaches here, so the XML word follows
// the code too. A SYN-ACK is what opens a port to either kind of scan, so
// the two reasons for an open port are one word here.
var xmlReasons = map[string]string{
	ReasonConnected: xmlReasonAccepted,
	ReasonSynAck:    xmlReasonAccepted,
	ReasonRefused:   xmlReasonRefused,
	ReasonNoAnswer:  xmlReasonNoResponse,

	ReasonUDPResponse:     xmlReasonUDPResponse,
	ReasonPortUnreachable: xmlReasonPortUnreachable,

	ReasonProtocolResponse:    xmlReasonProtocolResponse,
	ReasonProtocolUnreachable: xmlReasonProtocolUnreachable,

	ReasonNetUnreachable:  xmlReasonNetUnreachable,
	ReasonHostUnreachable: xmlReasonHostUnreachable,

	ReasonSkipDiscovery: xmlReasonUserSet,
}

// writeXML writes the XML report: the declaration, the line that names a
// stylesheet when the report has one, the document type line, a comment
// naming RaadMap, then the document.
func writeXML(w io.Writer, r Report) error {
	out := bufio.NewWriter(w)
	fmt.Fprintf(out, "%s%s<!DOCTYPE %s>\n<!-- %s -->\n", xml.Header, xmlStylesheetLine(r.Stylesheet), xmlRootName, xmlComment(r))
	enc := xml.NewEncoder(out)
	enc.Indent("", xmlIndent)
	if err := enc.Encode(buildXML(r)); err != nil {
		return err
	}
	if _, err := out.WriteString("\n"); err != nil {
		return err
	}
	return out.Flush()
}

// xmlStylesheetType is the kind of stylesheet the document may name: XSL
// transformations.
const xmlStylesheetType = "text/xsl"

// xmlStylesheetLine is the processing instruction that names a stylesheet
// for the document, on a line of its own, or nothing when there is none. It
// stands where the recommendation "Associating Style Sheets with XML
// documents" (W3C) puts it: before the root element. The address is the
// operator's, so it is sanitised and escaped like every other value; once
// escaped it holds no ">" and so cannot end the instruction early.
func xmlStylesheetLine(address string) string {
	if address == "" {
		return ""
	}
	var escaped strings.Builder
	// Escaping into a strings.Builder cannot fail.
	_ = xml.EscapeText(&escaped, []byte(Sanitise(address)))
	return fmt.Sprintf("<?xml-stylesheet href=\"%s\" type=\"%s\"?>\n", escaped.String(), xmlStylesheetType)
}

// xmlComment is the text of the comment that opens the document. A comment
// may not hold two hyphens in a row, so any such pair is broken up.
func xmlComment(r Report) string {
	text := joinNonEmpty(" ", programName, Sanitise(r.Version), "scan report")
	if !r.Started.IsZero() {
		text += ", started " + r.Started.Format(xmlTimeLayout)
	}
	return strings.ReplaceAll(text, "--", "-_")
}

// buildXML converts a Report to the document's root.
func buildXML(r Report) xmlRun {
	hosts := groupByHost(r)
	run := xmlRun{
		Scanner:         xmlScannerName,
		Args:            safeText(commandLine(r.Args)),
		Start:           unixSeconds(r.Started),
		StartText:       safeText(timeText(r.Started)),
		Version:         safeText(r.Version),
		LayoutVersion:   xmlLayoutVersion,
		DetailNamespace: XMLNamespace,
		ScanInfo:        xmlScanInfoOf(r),
		Hosts:           make([]xmlHost, len(hosts)),
		RunStats:        xmlRunStatsOf(r, hosts),
	}
	for i, h := range hosts {
		run.Hosts[i] = xmlHostOf(h, r)
	}
	return run
}

// xmlScanInfoOf says how the ports were scanned: one entry for each
// transport the scan tried, TCP, UDP, SCTP and the IP protocols in that
// order. A scan that tried no port at all has the one entry for TCP.
func xmlScanInfoOf(r Report) []xmlScanInfo {
	var infos []xmlScanInfo
	for _, entry := range []struct {
		kind, protocol string
		count          int
		scanned        []int
	}{
		{scanTypeOf(r), ProtocolTCP, max(r.Stats.Ports, len(r.ScannedPorts)), r.ScannedPorts},
		{xmlScanTypeUDP, ProtocolUDP, max(r.Stats.UDPPorts, len(r.ScannedUDPPorts)), r.ScannedUDPPorts},
		{ScanSCTPInit, ProtocolSCTP, max(r.Stats.SCTPPorts, len(r.ScannedSCTPPorts)), r.ScannedSCTPPorts},
		{ScanIPProto, ProtocolIP, max(r.Stats.Protocols, len(r.ScannedProtocols)), r.ScannedProtocols},
	} {
		if entry.count == 0 {
			continue
		}
		infos = append(infos, xmlScanInfo{
			Type: safeText(entry.kind), Protocol: safeText(entry.protocol),
			NumServices: entry.count, Services: safeText(compactRanges(entry.scanned)),
		})
	}
	if len(infos) == 0 {
		return []xmlScanInfo{{Type: safeText(scanTypeOf(r)), Protocol: ProtocolTCP}}
	}
	return infos
}

// scannedOf returns the ports of a transport the report says were scanned.
func scannedOf(r Report, protocol string) []int {
	switch protocol {
	case ProtocolUDP:
		return r.ScannedUDPPorts
	case ProtocolSCTP:
		return r.ScannedSCTPPorts
	case ProtocolIP:
		return r.ScannedProtocols
	}
	return r.ScannedPorts
}

// unixSeconds is a moment in seconds since 1970, or zero when it is not set.
func unixSeconds(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// timeText is a moment in words, or empty when it is not set.
func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(xmlTimeLayout)
}

// xmlRunStatsOf builds the closing totals of the document. The hosts element
// counts the addresses the document lists, so it always agrees with the host
// elements above it; RaadMap's own totals give the size of the scan and the
// vulnerability records that matched no port, summed over the ports.
func xmlRunStatsOf(r Report, hosts []hostReport) xmlRunStats {
	tally := countHosts(r, hosts)
	unmatched := countNotMatched(r.Records)
	seconds := fmt.Sprintf("%.2f", elapsed(r).Seconds())
	finished := timeText(r.Finished)
	summary := fmt.Sprintf("%s; %s scanned in %s seconds",
		joinNonEmpty(" at ", programName+" done", finished), tally.summary(), seconds)
	return xmlRunStats{
		Finished: xmlFinished{
			Time:     unixSeconds(r.Finished),
			TimeText: safeText(finished),
			Summary:  safeText(summary),
			Elapsed:  safeText(seconds),
			Exit:     xmlExitSuccess,
		},
		Hosts: xmlHostCount{Up: tally.up, Down: tally.listed - tally.up, Total: tally.listed},
		Totals: xmlTotals{
			Hosts: tally.scanned, Ports: r.Stats.Ports,
			Open: r.Stats.Open, Closed: r.Stats.Closed, Filtered: r.Stats.Filtered,
			Unfiltered: r.Stats.Unfiltered, OpenFiltered: r.Stats.OpenFiltered,
			UDP:         xmlUDPCountsOf(r.Stats.UDPPorts, r.Stats.UDP, tally.untestedUDP),
			SCTP:        xmlUDPCountsOf(r.Stats.SCTPPorts, r.Stats.SCTP, tally.untestedSCTP),
			Protocols:   xmlUDPCountsOf(r.Stats.Protocols, r.Stats.ProtocolCounts, tally.untestedIP),
			Conditional: unmatched.conditional, RuledOutTotal: unmatched.ruledOut,
			RuledOutKnownExploited: unmatched.ruledOutExploited,
		},
		Caveats: xmlCaveatsOf(r.Caveats),
	}
}

// xmlHostOf builds one address's element.
func xmlHostOf(h hostReport, r Report) xmlHost {
	return xmlHost{
		StartTime: unixSeconds(r.Started),
		EndTime:   unixSeconds(r.Finished),
		Status:    xmlStatusOf(r.Scan, h.Host),
		Address:   xmlAddress{Addr: safeText(h.IP), AddrType: addressType(h.IP)},
		HostNames: xmlHostNamesOf(h.Host),
		Ports:     xmlPortsOf(h, r),
		Trace:     xmlTraceOf(h.Route),
		Times:     xmlTimesOf(h.Host),
		Detail: xmlHostDetail{
			Up: h.Up, LatencyMS: h.LatencyMS,
			Open: h.Open, Closed: h.Closed, Filtered: h.Filtered, Untested: h.Untested,
			Unfiltered: h.Unfiltered, OpenFiltered: h.OpenFiltered,
			FoundBy: safeText(h.FoundBy), FoundReason: safeText(h.FoundReason),
			Unfinished:   h.Unfinished,
			UDP:          xmlHostUDPOf(h, r.Stats.UDPPorts),
			SCTP:         xmlHostCountsOf(h.SCTP, r.Stats.SCTPPorts, h.UntestedSCTP),
			Protocols:    xmlHostCountsOf(h.Protocols, r.Stats.Protocols, h.UntestedIP),
			ReverseNames: named(h.ReverseNames), OS: named(h.OS), OSCPE: named(h.OSCPE),
			Neighbour: xmlNeighbourOf(h.Neighbour),
			Wait:      xmlAnswerWaitOf(h.Wait),
			Honeypot:  xmlHoneypotOf(h.Honeypot),
		},
	}
}

// xmlStatusOf says whether an address answered. An address is up because a
// port accepted a connection, because one refused it or, when no port of
// the scan answered, because it answered host discovery (Host.FoundReason)
// or the device answered local network discovery. That last reason is
// written in RaadMap's own word, the Method constant.
func xmlStatusOf(scan string, h Host) xmlStatus {
	refused := safeText(xmlReason(scan, "", StateClosed, ProtocolTCP))
	switch {
	case !h.Up:
		return xmlStatus{State: xmlHostDown, Reason: xmlReasonNoResponse}
	case h.Open > 0:
		return xmlStatus{State: xmlHostUp, Reason: safeText(xmlReason(scan, "", StateOpen, ProtocolTCP))}
	case h.Closed > 0:
		return xmlStatus{State: xmlHostUp, Reason: refused}
	case h.Unfiltered > 0:
		return xmlStatus{State: xmlHostUp, Reason: safeText(xmlReason(scan, "", StateUnfiltered, ProtocolTCP))}
	case h.udp().Open > 0:
		return xmlStatus{State: xmlHostUp, Reason: xmlReasonUDPResponse}
	case h.udp().Closed > 0:
		return xmlStatus{State: xmlHostUp, Reason: xmlReasonPortUnreachable}
	}
	for _, protocol := range []string{ProtocolSCTP, ProtocolIP} {
		c := h.countsOf(protocol)
		if c.Open > 0 {
			return xmlStatus{State: xmlHostUp, Reason: safeText(xmlReason(scan, "", StateOpen, protocol))}
		}
		if c.Closed > 0 {
			return xmlStatus{State: xmlHostUp, Reason: safeText(xmlReason(scan, "", StateClosed, protocol))}
		}
	}
	if h.FoundReason != "" {
		return xmlStatus{State: xmlHostUp, Reason: safeText(xmlReason(scan, h.FoundReason, "", ""))}
	}
	if method := localAnswer(h.Neighbour); method != "" {
		return xmlStatus{State: xmlHostUp, Reason: safeText(method)}
	}
	return xmlStatus{State: xmlHostUp, Reason: refused}
}

// addressType names an address's family. Text that is not an address at all
// is reported as IPv4 unless it holds a colon.
func addressType(ip string) safeText {
	addr, err := netip.ParseAddr(ip)
	if err == nil && addr.Is4() {
		return xmlAddressIPv4
	}
	if err == nil || strings.Contains(ip, ":") {
		return xmlAddressIPv6
	}
	return xmlAddressIPv4
}

// xmlHostNamesOf lists an address's names: the one the operator gave, then
// those it resolves back to.
func xmlHostNamesOf(h Host) xmlHostNames {
	var names []xmlHostName
	if h.Name != "" && h.Name != h.IP {
		names = append(names, xmlHostName{Name: safeText(h.Name), Type: xmlNameGiven})
	}
	for _, name := range h.ReverseNames {
		names = append(names, xmlHostName{Name: safeText(name), Type: xmlNameReverse})
	}
	return xmlHostNames{Names: names}
}

// xmlTimesOf carries what was measured of how quickly an address answers,
// in microseconds: the figures of its adaptive wait when it has one, else
// the median latency alone, or nothing when none was measured.
func xmlTimesOf(h Host) *xmlTimes {
	if w := h.Wait; w != nil {
		return &xmlTimes{
			SRTT:   int64(w.SmoothedMS * microsecondsPerMS),
			RTTVar: int64(w.VarianceMS * microsecondsPerMS),
			To:     int64(w.TimeoutMS * microsecondsPerMS),
		}
	}
	if h.LatencyMS <= 0 {
		return nil
	}
	return &xmlTimes{SRTT: int64(h.LatencyMS * microsecondsPerMS)}
}

// xmlAnswerWaitOf converts an AnswerWait; nil stays nil, so an address
// with none has no element.
func xmlAnswerWaitOf(w *AnswerWait) *xmlAnswerWait {
	if w == nil {
		return nil
	}
	return &xmlAnswerWait{SmoothedMS: w.SmoothedMS, VarianceMS: w.VarianceMS, TimeoutMS: w.TimeoutMS, Samples: w.Samples}
}

// xmlPortsOf builds an address's ports: the counts of those not listed, then
// each listed port. It returns nil when there is nothing to say.
func xmlPortsOf(h hostReport, r Report) *xmlPorts {
	hidden := h.hidden()
	if len(hidden) == 0 && len(h.Records) == 0 {
		return nil
	}
	ports := &xmlPorts{}
	for _, group := range hidden {
		scanned := scannedOf(r, group.Protocol)
		extra := xmlExtraPorts{State: safeText(group.State), Count: group.Count}
		reasons := h.hiddenReasons(r.Scan, group)
		if len(reasons) <= 1 {
			extra.Reasons = []xmlExtraReasons{{
				Reason: safeText(xmlReason(r.Scan, "", group.State, group.Protocol)),
				Count:  group.Count,
				Proto:  safeText(group.Protocol),
				Ports:  safeText(hiddenRanges(h, hidden, group.Protocol, scanned)),
			}}
			if len(reasons) == 1 {
				extra.Reasons[0].Reason = safeText(xmlReason(r.Scan, reasons[0].reason, group.State, group.Protocol))
			}
		}
		if len(reasons) > 1 {
			// Each reason its own element, with its count; which port has
			// which reason is not known for ports that are not listed.
			for _, reason := range reasons {
				extra.Reasons = append(extra.Reasons, xmlExtraReasons{
					Reason: safeText(xmlReason(r.Scan, reason.reason, group.State, group.Protocol)),
					Count:  reason.count,
					Proto:  safeText(group.Protocol),
				})
			}
		}
		ports.Extra = append(ports.Extra, extra)
	}
	for _, rec := range h.Records {
		ports.Ports = append(ports.Ports, xmlPortOf(r.Scan, rec))
	}
	return ports
}

// hiddenRanges names the ports of one transport that are not listed, as
// ranges. It can do so only when the report says which ports were scanned
// and a single state accounts for every port of the transport not listed;
// otherwise it returns nothing rather than a guess.
func hiddenRanges(h hostReport, hidden []hiddenPorts, protocol string, scanned []int) string {
	var groups []hiddenPorts
	for _, group := range hidden {
		if group.Protocol == protocol {
			groups = append(groups, group)
		}
	}
	if len(scanned) == 0 || len(groups) != 1 {
		return ""
	}
	var listed []int
	for _, rec := range h.Records {
		if laneOf(rec) == protocol {
			listed = append(listed, rec.Port)
		}
	}
	rest := without(scanned, listed)
	if len(rest) != groups[0].Count {
		return ""
	}
	return compactRanges(rest)
}

// xmlHostCountsOf carries an address's counts of SCTP ports or IP
// protocols, or nothing when the scan tried none on it.
func xmlHostCountsOf(c *PortCounts, portsEach, untested int) *xmlUDPCounts {
	if c == nil {
		return nil
	}
	return xmlUDPCountsOf(portsEach, *c, untested)
}

// xmlTraceOf builds the trace element of a route, or nothing when none was
// traced. The round trip is in milliseconds with two decimals.
func xmlTraceOf(route *Route) *xmlTrace {
	if route == nil {
		return nil
	}
	trace := &xmlTrace{Port: route.Port, Proto: safeText(route.Protocol), Probe: safeText(route.Probe)}
	for _, hop := range route.Hops {
		if hop.IP == "" {
			continue
		}
		x := xmlHop{TTL: hop.TTL, IPAddr: safeText(hop.IP), RTT: safeText(strconv.FormatFloat(hop.RTTMS, 'f', HopRTTDecimals, 64))}
		if len(hop.Names) > 0 {
			x.Host = safeText(hop.Names[0])
		}
		trace.Hops = append(trace.Hops, x)
	}
	return trace
}

// xmlHostUDPOf carries an address's UDP counts, or nothing when the scan
// tried no UDP port on it.
func xmlHostUDPOf(h hostReport, portsEach int) *xmlUDPCounts {
	if h.UDP == nil {
		return nil
	}
	return xmlUDPCountsOf(portsEach, *h.UDP, h.UntestedUDP)
}

// xmlUDPCountsOf builds the element that counts UDP ports by outcome, or
// nothing when no UDP port was tried.
func xmlUDPCountsOf(ports int, c PortCounts, untested int) *xmlUDPCounts {
	if ports == 0 && c.total() == 0 {
		return nil
	}
	return &xmlUDPCounts{
		Ports: ports, Open: c.Open, Closed: c.Closed, Filtered: c.Filtered,
		OpenFiltered: c.OpenFiltered, Untested: untested,
	}
}

// xmlReason writes why a port is in its state in the words readers know. An
// empty reason is taken from the state.
func xmlReason(scan, reason, state, protocol string) string {
	if reason == "" {
		reason = stateReason(scan, state, protocol)
	}
	if known, ok := xmlReasons[reason]; ok {
		return known
	}
	return reason
}

// xmlPortOf builds one port's element.
func xmlPortOf(scan string, rec Record) xmlPort {
	return xmlPort{
		Protocol: safeText(rec.Protocol),
		PortID:   rec.Port,
		State:    xmlState{State: safeText(rec.State), Reason: safeText(xmlReason(scan, rec.Reason, rec.State, rec.Protocol))},
		Service:  xmlServiceOf(rec),
		Detail:   xmlPortDetailOf(rec),
	}
}

// xmlServiceOf builds the service element of a port: the identified service,
// or the guess from the port number marked as a guess, or nothing when the
// service is unknown and the number suggests none.
func xmlServiceOf(rec Record) *xmlService {
	service := &xmlService{Name: safeText(rec.Service), Method: xmlMethodProbed, Conf: xmlConfProbed}
	if rec.Service == "" || rec.Service == ServiceUnknown {
		if rec.ServiceGuess == "" {
			return nil
		}
		service = &xmlService{Name: safeText(rec.ServiceGuess), Method: xmlMethodTable, Conf: xmlConfTable}
	}
	service.Product = safeText(rec.Product)
	service.Version = safeText(rec.Version)
	service.ExtraInfo = safeText(joinNonEmpty("; ", distribution(rec), infoText(rec)))
	service.OSType = safeText(rec.OS)
	if rec.TLS != nil && rec.Service != serviceTLS {
		service.Tunnel = xmlTunnelTLS
	}
	for _, id := range rec.CPE {
		if uri, ok := cpeURI(id); ok {
			id = uri
		}
		service.CPE = append(service.CPE, safeText(id))
	}
	return service
}
