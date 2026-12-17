package output

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// This file writes the report for line tools (grep, awk, cut). Each address
// has a status line, which such tools search to list the hosts that are up,
// and after it, when there is more to say, a line with its ports and the
// rest, the ports all on that one line. The fields of a line are separated
// by tabs. The form is the one such tools already expect, written from
// general knowledge of how it is used (see CLEAN_ROOM.md).
//
// Every line between the opening and the closing comment is a host's, so
// the form carries no closing notes and no caveats of the run (Report.Notes
// and Report.Caveats); docs/OUTPUT.md tells its reader where to look for
// those.

// Layout of a line.
const (
	// grepFieldSeparator separates the fields of a host's line.
	grepFieldSeparator = "\t"
	// grepPortSeparator separates the ports inside the Ports field.
	grepPortSeparator = ", "
	// grepSlashReplacement stands for a slash in text a service supplied,
	// because the slash separates a port's values.
	grepSlashReplacement = "|"
	// grepCommaReplacement stands for a comma in text a service supplied,
	// because a comma separates the ports.
	grepCommaReplacement = ";"
	// grepLabelMark ends the label of every field ("Status: Up"), and
	// grepLabelMarkReplacement stands for it in text a service supplied, so
	// that text can never hold a field's label followed by a value.
	grepLabelMark            = ": "
	grepLabelMarkReplacement = ":"
	// grepTunnelText is put before a service that runs inside TLS; with the
	// slash replaced it reads "ssl|http", the label line tools search for.
	grepTunnelText = "ssl/"
	// grepCommentMark begins the first and last lines, which are not hosts.
	grepCommentMark = "# "
)

// Words of the Status field.
const (
	grepStatusUp   = "Up"
	grepStatusDown = "Down"
)

// writeGrep writes the report for line tools: a comment line, the lines of
// each address, and a closing comment line with the totals.
func writeGrep(w io.Writer, r Report) error {
	out := bufio.NewWriter(w)
	hosts := groupByHost(r)
	fmt.Fprintln(out, grepOpening(r))
	for _, h := range hosts {
		for _, line := range grepHostLines(h) {
			fmt.Fprintln(out, line)
		}
	}
	fmt.Fprintln(out, grepClosing(r, hosts))
	return out.Flush()
}

// grepOpening is the first line: the scanner, when the scan started and the
// command line.
func grepOpening(r Report) string {
	line := joinNonEmpty(" ", programName, Sanitise(r.Version), "scan")
	if !r.Started.IsZero() {
		line += " started " + r.Started.Format(xmlTimeLayout)
	}
	if len(r.Args) > 0 {
		line += " as: " + Sanitise(commandLine(r.Args))
	}
	return Printable(grepCommentMark + line)
}

// grepClosing is the last line: when the scan finished and its totals.
func grepClosing(r Report, hosts []hostReport) string {
	line := programName + " done"
	if !r.Finished.IsZero() {
		line += " at " + r.Finished.Format(xmlTimeLayout)
	}
	line += fmt.Sprintf(" -- %s scanned in %.2f seconds", countHosts(r, hosts).summary(), elapsed(r).Seconds())
	return Printable(grepCommentMark + line)
}

// grepHostLines are the lines of one address. The first is its status line:
// the Host field and Status, and nothing else, so a tool can anchor a search
// on either end of it. The second holds everything else that is known and is
// left out when nothing is: the Host field again, then Ports (when any port
// is listed), Protocols (when an IP protocol is listed), one Ignored State
// for each state with ports that are not listed (Ignored UDP State, Ignored
// SCTP State and Ignored Protocol State for the other transports), OS (when
// the services state one), Hardware Address and Found By (when local
// network discovery found the device) and Route (when a route was traced).
func grepHostLines(h hostReport) []string {
	host := grepHostField(h)
	status := grepStatusDown
	if h.Up {
		status = grepStatusUp
	}
	lines := []string{host + grepFieldSeparator + "Status: " + status}
	if detail := grepDetailFields(h); len(detail) > 0 {
		lines = append(lines, strings.Join(append([]string{host}, detail...), grepFieldSeparator))
	}
	return lines
}

// grepHostField is the field that begins every line of an address: the
// address, then in brackets the name it goes by. That is the name the
// operator gave for it or, when an address was given, the first name the
// address resolves back to; the brackets are empty when it has neither.
func grepHostField(h hostReport) string {
	name := ""
	switch {
	case h.Name != "" && h.Name != h.IP:
		name = h.Name
	case len(h.ReverseNames) > 0:
		name = h.ReverseNames[0]
	}
	return fmt.Sprintf("Host: %s (%s)", grepValue(h.IP), grepValue(name))
}

// grepDetailFields are the fields of an address's second line, in order;
// empty when the scan has nothing to say of the address beyond its status.
func grepDetailFields(h hostReport) []string {
	var fields []string
	var ports, protocols []string
	for _, rec := range h.Records {
		if rec.Protocol == ProtocolIP {
			protocols = append(protocols, grepProtocolEntry(rec))
			continue
		}
		ports = append(ports, grepPortEntry(rec))
	}
	if len(ports) > 0 {
		fields = append(fields, "Ports: "+strings.Join(ports, grepPortSeparator))
	}
	if len(protocols) > 0 {
		fields = append(fields, "Protocols: "+strings.Join(protocols, grepPortSeparator))
	}
	for _, group := range h.hidden() {
		// The field for TCP ports keeps the name tools already read; the
		// ports of every other transport not listed get a field of their
		// own.
		label := map[string]string{ProtocolUDP: "Ignored UDP State", ProtocolSCTP: "Ignored SCTP State", ProtocolIP: "Ignored Protocol State"}[group.Protocol]
		if label == "" {
			label = "Ignored State"
		}
		fields = append(fields, fmt.Sprintf("%s: %s (%d)", label, group.State, group.Count))
	}
	if len(h.OS) > 0 {
		names, _ := boundedList(h.OS, textListLimit, textFieldLimit)
		for i, name := range names {
			names[i] = grepSeparators(name)
		}
		fields = append(fields, "OS: "+strings.Join(names, "; "))
	}
	fields = append(fields, grepHoneypotField(h.Honeypot)...)
	fields = append(fields, grepNeighbourFields(h.Neighbour)...)
	if h.Route != nil {
		fields = append(fields, grepRouteField(*h.Route))
	}
	return fields
}

// grepRouteField is the route traced to an address: how it was traced,
// then each hop as its distance, its address and its round trip, separated
// like the ports: "Route: TCP SYN to port 80; 1 10.0.0.1 0.21 ms, 2 no
// answer, 3 10.0.1.5 0.40 ms".
func grepRouteField(route Route) string {
	hops := make([]string, len(route.Hops))
	for i, hop := range route.Hops {
		if hop.IP == "" {
			hops[i] = fmt.Sprintf("%d %s", hop.TTL, noHopAnswer)
			continue
		}
		hops[i] = fmt.Sprintf("%d %s %s", hop.TTL, grepValue(hop.IP), hopRTTText(hop.RTTMS))
	}
	return "Route: " + route.TracedBy() + "; " + strings.Join(hops, grepPortSeparator)
}

// grepProtocolEntry is one IP protocol inside the Protocols field: its
// number, its state and its name, each followed by a slash.
func grepProtocolEntry(rec Record) string {
	return fmt.Sprintf("%d/%s/%s/", rec.Port, grepValue(rec.State), grepValue(rec.Service))
}

// grepNeighbourFields are the fields of a device local network discovery
// found: its hardware address, with the organisation its block is assigned
// to in brackets (empty brackets when none is known), and the ways it was
// found, separated like the names of the OS field.
func grepNeighbourFields(n *Neighbour) []string {
	if n == nil {
		return nil
	}
	var fields []string
	if n.HardwareAddress != "" {
		fields = append(fields, fmt.Sprintf("Hardware Address: %s (%s)", grepValue(n.HardwareAddress), grepValue(n.Vendor)))
	}
	if len(n.Methods) > 0 {
		methods, _ := boundedList(n.Methods, textListLimit, textShortLimit)
		for i, method := range methods {
			methods[i] = grepSeparators(method)
		}
		fields = append(fields, "Found By: "+strings.Join(methods, "; "))
	}
	return fields
}

// grepPortEntry is one port inside the Ports field: seven values, each
// followed by a slash. In order: port number, state, protocol, owner (always
// empty), service, RPC information (always empty) and version.
func grepPortEntry(rec Record) string {
	return fmt.Sprintf("%d/%s/%s//%s//%s/", rec.Port,
		grepValue(rec.State), grepValue(rec.Protocol),
		grepValue(serviceLabel(rec, grepTunnelText)), grepValue(versionText(rec)))
}

// grepValue makes text a service or a name server supplied safe anywhere on
// a host's line. It is sanitised and bounded, so it holds no tab or line
// break that could start another field or another line, and then the
// characters the line gives a meaning to are replaced (grepSeparators).
func grepValue(s string) string {
	return grepSeparators(bounded(s, textFieldLimit))
}

// grepSeparators replaces, in a value that is sanitised already, the
// characters a host's line gives a meaning to: a slash becomes "|" and a
// comma ";", so the value can never be read as another value or another
// port; and a colon loses the space after it, so it can never read as a
// field such as "Status: Up", even to a tool that searches the whole line.
func grepSeparators(clean string) string {
	clean = strings.ReplaceAll(clean, "/", grepSlashReplacement)
	clean = strings.ReplaceAll(clean, ",", grepCommaReplacement)
	for strings.Contains(clean, grepLabelMark) {
		clean = strings.ReplaceAll(clean, grepLabelMark, grepLabelMarkReplacement)
	}
	return clean
}
