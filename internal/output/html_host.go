package output

import (
	"fmt"
	"net/netip"
)

// This file builds what the HTML report shows of one address: its row in
// the table of hosts, and its own section with its addresses, names,
// hardware address, operating system and ports.

// Words the page uses for an address as a whole.
const (
	htmlHostUp   = "up"
	htmlHostDown = "down"
	// htmlStatedNote says where an operating system's name came from.
	htmlStatedNote = "as the host's services state it; not measured"
	// htmlHostAnchor begins the name of a host's section inside the page.
	htmlHostAnchor = "host-"
)

// htmlHost is one address as the page shows it.
type htmlHost struct {
	// Anchor names the host's section inside the page, for the link from
	// the table of hosts. It is built from the host's position and holds
	// nothing of the scan.
	Anchor string
	// Title names the address: the name the operator gave with the address
	// in brackets, or the address alone.
	Title string
	// Address is the address scanned and Names every name it goes by.
	Address, Names string
	// Up reports that the address answered, and State says so in a word.
	Up    bool
	State string
	// Latency is the median time an answer took, or "".
	Latency string
	// Open, Closed and Filtered count the address's ports by outcome, of
	// both transports; OpenFiltered counts its UDP ports that gave no
	// answer. The host's fields give each transport's counts apart.
	Open, Closed, Filtered, OpenFiltered int
	// Matched is how many vulnerabilities matched its ports and Exploited
	// how many of those are known to be exploited.
	Matched, Exploited int
	// OS names the operating systems its services state.
	OS string
	// Status says in a sentence whether the address answered.
	Status string
	// Fields are the labelled lines of the host's section.
	Fields []htmlField
	// Remarks count the ports that have no row in the table.
	Remarks []string
	// Ports are the reported ports, lowest first.
	Ports []htmlPort
}

// newHTMLHost builds the view of one address. number is its position on the
// page, from one; r is the report, whose scan type words why each port is
// in its state and whose start is the moment certificates are measured
// from. The page always says what shows an address to be up and why each
// port is in its state: a report handed to someone else should carry it.
func newHTMLHost(h hostReport, number int, r Report) htmlHost {
	scan, now := r.Scan, scanTime(r)
	var all PortCounts
	for _, protocol := range lanes {
		all.Add(h.countsOf(protocol))
	}
	host := htmlHost{
		Anchor:       fmt.Sprintf("%s%d", htmlHostAnchor, number),
		Title:        hostTitle(h.Host),
		Address:      clean(h.IP),
		Names:        joinList(cleanAll(allNames(h.Host))),
		Up:           h.Up,
		State:        htmlHostDown,
		Open:         all.Open,
		Closed:       all.Closed + all.Unfiltered,
		Filtered:     all.Filtered,
		OpenFiltered: all.OpenFiltered,
		OS:           joinList(cleanAll(h.OS)),
		Status:       hostStatus(scan, h, true),
		Fields:       hostFields(h, triedTCP(r), triedUDP(r)),
		Remarks:      hostRemarks(scan, h),
		Ports:        make([]htmlPort, len(h.Records)),
	}
	if h.Up {
		host.State = htmlHostUp
	}
	if h.LatencyMS > 0 {
		host.Latency = latencyText(h.LatencyMS)
	}
	for i, rec := range h.Records {
		host.Ports[i] = newHTMLPort(rec, fmt.Sprintf("%s-port-%d", host.Anchor, i+1), scan, now)
		matched, _ := rec.vulnerabilityTotals()
		host.Matched += matched
		host.Exploited += CountKnownExploited(rec.Vulnerabilities)
	}
	return host
}

// allNames lists every name an address goes by, without repeats: the name
// the operator gave, the names it resolves back to and the names the device
// itself gave.
func allNames(h Host) []string {
	names := deviceNames(h)
	if h.Name == "" || h.Name == h.IP {
		return names
	}
	for _, name := range names {
		if name == h.Name {
			return names
		}
	}
	return append([]string{h.Name}, names...)
}

// hostFields builds the labelled lines of a host's section: its addresses,
// whether the scan was stopped before it was done with it, what the
// adaptive wait learned of it, its names with where each came from, its
// hardware address and maker, how local network discovery found it, what
// the device says of itself, the operating system its services state, and
// its ports of each transport by state when the scan tried UDP ports. tcp
// and udp say which transports the scan tried, for the rule of the wait.
func hostFields(h hostReport, tcp, udp bool) []htmlField {
	fields := []htmlField{{Label: addressLabel(h.IP), Values: []string{clean(h.IP)}, Code: true}}
	add := func(label string, code bool, values ...string) {
		if kept := nonEmpty(values); len(kept) > 0 {
			fields = append(fields, htmlField{Label: label, Values: kept, Code: code})
		}
	}
	if h.Unfinished {
		add("Unfinished", false, StartOfLine(unfinishedNote))
	}
	if h.Wait != nil {
		add("Answer wait", false, answerWaitText(*h.Wait, tcp, udp))
	}
	if h.Name != "" && h.Name != h.IP {
		add("Name given", false, clean(h.Name))
	}
	add("Reverse names", false, cleanAll(h.ReverseNames)...)
	if n := h.Neighbour; n != nil {
		add("Hardware address", true, clean(n.HardwareAddress))
		add("Maker", false, makerText(*n))
		add("Found by", false, foundByText(*n, 0))
		add("Device names", false, deviceNameList(n.Names)...)
		add("Device", false, joinNonEmpty(", ", htmlLabelled("maker", n.Maker), htmlLabelled("model", n.Model)))
		add("Services announced", true, cleanAll(n.Services)...)
		add("Workgroup", false, clean(n.Workgroup))
	}
	if len(h.OS) > 0 {
		add("Operating system", false, joinList(cleanAll(h.OS))+" ("+htmlStatedNote+")")
	}
	add("Operating system identifiers", true, cleanAll(h.OSCPE)...)
	fields = append(fields, htmlHoneypotFields(h.Honeypot)...)
	if h.UDP != nil || h.SCTP != nil || h.Protocols != nil {
		add("TCP ports", false, fmt.Sprintf("%d open, %s", h.Open, notOpenText(h.countsOf(ProtocolTCP))))
	}
	if h.UDP != nil {
		add("UDP ports", false, fmt.Sprintf("%d open, %d closed, %d filtered, %d %s",
			h.UDP.Open, h.UDP.Closed, h.UDP.Filtered, h.UDP.OpenFiltered, StateOpenFiltered))
	}
	if h.SCTP != nil {
		add("SCTP ports", false, fmt.Sprintf("%d open, %s", h.SCTP.Open, notOpenText(*h.SCTP)))
	}
	if h.Protocols != nil {
		add("IP protocols", false, fmt.Sprintf("%d open, %s", h.Protocols.Open, notOpenText(*h.Protocols)))
	}
	if h.Route != nil {
		add("Route", false, routeSummary(*h.Route))
		add("Hops", true, hopTexts(*h.Route)...)
	}
	return fields
}

// hopTexts words each hop of a route for the HTML report: "1: 10.0.0.1,
// 0.21 ms", with the hop's first name before its address, or "2: no
// answer".
func hopTexts(route Route) []string {
	texts := make([]string, len(route.Hops))
	for i, hop := range route.Hops {
		cells := hopCells(hop)
		texts[i] = cells[0] + ": " + clean(cells[2])
		if cells[1] != "" {
			texts[i] += ", " + cells[1]
		}
	}
	return texts
}

// addressLabel names an address by its family: "IPv4 address", "IPv6
// address", or "Address" for text that is no address.
func addressLabel(ip string) string {
	address, err := netip.ParseAddr(ip)
	switch {
	case err != nil:
		return "Address"
	case address.Is4() || address.Is4In6():
		return "IPv4 address"
	default:
		return "IPv6 address"
	}
}

// makerText names the organisation a hardware address's block is assigned
// to, or says why the address names none.
func makerText(n Neighbour) string {
	switch {
	case n.Vendor != "":
		return clean(n.Vendor)
	case n.HardwareAddress != "" && n.AddressKind == AddressLocal:
		return "None: the address was " + localAddressNote
	default:
		return ""
	}
}

// deviceNameList lists the names a device gave, each followed by where the
// name came from.
func deviceNameList(names []DeviceName) []string {
	items := make([]string, len(names))
	for i, name := range names {
		items[i] = clean(name.Name)
		if name.Source != "" {
			items[i] += " (" + clean(name.Source) + ")"
		}
	}
	return items
}

// htmlLabelled returns "label value" with the value made safe, or nothing
// when there is no value.
func htmlLabelled(label, value string) string {
	if value == "" {
		return ""
	}
	return label + " " + clean(value)
}

// hostRemarks counts the ports of an address that have no row in its table:
// those with an outcome that the scan was not asked to list, by transport
// and state, each with its reason in the words of the scan type, and those
// never tried.
func hostRemarks(scan string, h hostReport) []string {
	var remarks []string
	for _, group := range h.hidden() {
		remarks = append(remarks, fmt.Sprintf("Not shown: %d %s %s %s (%s).", group.Count, group.State, group.Protocol,
			unitOf(group.Protocol, group.Count), h.hiddenWhy(scan, group)))
	}
	for _, protocol := range lanes {
		if n := h.untestedOf(protocol); n > 0 {
			remarks = append(remarks, fmt.Sprintf("Not tested: %d %s %s (%s).", n, protocol, unitOf(protocol, n), notTestedNote))
		}
	}
	return remarks
}

// nonEmpty returns the values that are not empty.
func nonEmpty(values []string) []string {
	var kept []string
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}
