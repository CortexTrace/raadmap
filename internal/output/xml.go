package output

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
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
	// xmlScanType is RaadMap's scan method: a full TCP connection.
	xmlScanType = "connect"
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
)

// xmlReasons maps RaadMap's reasons to the words readers of the layout know.
// A reason with no entry (ReasonUnreachable) is written in RaadMap's word.
var xmlReasons = map[string]string{
	ReasonConnected: xmlReasonAccepted,
	ReasonRefused:   xmlReasonRefused,
	ReasonNoAnswer:  xmlReasonNoResponse,
}

// writeXML writes the XML report: the declaration, the document type line, a
// comment naming RaadMap, then the document.
func writeXML(w io.Writer, r Report) error {
	out := bufio.NewWriter(w)
	fmt.Fprintf(out, "%s<!DOCTYPE %s>\n<!-- %s -->\n", xml.Header, xmlRootName, xmlComment(r))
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
		ScanInfo: xmlScanInfo{
			Type:        xmlScanType,
			Protocol:    ProtocolTCP,
			NumServices: max(r.Stats.Ports, len(r.ScannedPorts)),
			Services:    safeText(compactRanges(r.ScannedPorts)),
		},
		Hosts:    make([]xmlHost, len(hosts)),
		RunStats: xmlRunStatsOf(r, hosts),
	}
	for i, h := range hosts {
		run.Hosts[i] = xmlHostOf(h, r)
	}
	return run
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
		Status:    xmlStatusOf(h.Host),
		Address:   xmlAddress{Addr: safeText(h.IP), AddrType: addressType(h.IP)},
		HostNames: xmlHostNamesOf(h.Host),
		Ports:     xmlPortsOf(h, r.ScannedPorts),
		Times:     xmlTimesOf(h.LatencyMS),
		Detail: xmlHostDetail{
			Up: h.Up, LatencyMS: h.LatencyMS,
			Open: h.Open, Closed: h.Closed, Filtered: h.Filtered, Untested: h.Untested,
			ReverseNames: named(h.ReverseNames), OS: named(h.OS), OSCPE: named(h.OSCPE),
			Neighbour: xmlNeighbourOf(h.Neighbour),
		},
	}
}

// xmlStatusOf says whether an address answered. An address is up because a
// port accepted a connection, because one refused it or, when no port of
// the scan answered, because the device answered local network discovery.
// That last reason is written in RaadMap's own word, the Method constant.
func xmlStatusOf(h Host) xmlStatus {
	switch {
	case !h.Up:
		return xmlStatus{State: xmlHostDown, Reason: xmlReasonNoResponse}
	case h.Open > 0:
		return xmlStatus{State: xmlHostUp, Reason: xmlReasonAccepted}
	case h.Closed > 0:
		return xmlStatus{State: xmlHostUp, Reason: xmlReasonRefused}
	}
	if method := localAnswer(h.Neighbour); method != "" {
		return xmlStatus{State: xmlHostUp, Reason: safeText(method)}
	}
	return xmlStatus{State: xmlHostUp, Reason: xmlReasonRefused}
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

// xmlTimesOf carries the median latency in microseconds, or nothing when none
// was measured.
func xmlTimesOf(latencyMS float64) *xmlTimes {
	if latencyMS <= 0 {
		return nil
	}
	return &xmlTimes{SRTT: int64(latencyMS * microsecondsPerMS)}
}

// xmlPortsOf builds an address's ports: the counts of those not listed, then
// each listed port. It returns nil when there is nothing to say.
func xmlPortsOf(h hostReport, scanned []int) *xmlPorts {
	hidden := h.hidden()
	if len(hidden) == 0 && len(h.Records) == 0 {
		return nil
	}
	ports := &xmlPorts{}
	for _, group := range hidden {
		ports.Extra = append(ports.Extra, xmlExtraPorts{
			State: safeText(group.State),
			Count: group.Count,
			Reasons: xmlExtraReasons{
				Reason: safeText(xmlReason("", group.State)),
				Count:  group.Count,
				Proto:  ProtocolTCP,
				Ports:  safeText(hiddenRanges(h, hidden, scanned)),
			},
		})
	}
	for _, rec := range h.Records {
		ports.Ports = append(ports.Ports, xmlPortOf(rec))
	}
	return ports
}

// hiddenRanges names the ports that are not listed, as ranges. It can do so
// only when the report says which ports were scanned and a single state
// accounts for every port not listed; otherwise it returns nothing rather
// than a guess.
func hiddenRanges(h hostReport, hidden []hiddenPorts, scanned []int) string {
	if len(scanned) == 0 || len(hidden) != 1 {
		return ""
	}
	listed := make([]int, len(h.Records))
	for i, rec := range h.Records {
		listed[i] = rec.Port
	}
	rest := without(scanned, listed)
	if len(rest) != hidden[0].Count {
		return ""
	}
	return compactRanges(rest)
}

// xmlReason writes why a port is in its state in the words readers know. An
// empty reason is taken from the state.
func xmlReason(reason, state string) string {
	if reason == "" {
		reason = stateReason(state)
	}
	if known, ok := xmlReasons[reason]; ok {
		return known
	}
	return reason
}

// xmlPortOf builds one port's element.
func xmlPortOf(rec Record) xmlPort {
	return xmlPort{
		Protocol: safeText(rec.Protocol),
		PortID:   rec.Port,
		State:    xmlState{State: safeText(rec.State), Reason: safeText(xmlReason(rec.Reason, rec.State))},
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
