package output

import (
	"fmt"
	"strconv"
	"time"
)

// This file holds the detail a scan reports beyond product and version. The
// scanner fills these types, the report prints them and the vulnerability
// matcher adds to them, so the three can be built apart: none of them needs
// another's code to compile, only these types.

// Match kinds for Vulnerability.Match.
const (
	// MatchVersion marks a vulnerability matched from the product and version
	// alone. A distribution may have patched the fault without changing the
	// version, so such a match is a lead to check, never a confirmed finding.
	MatchVersion = "version"
	// MatchProduct marks a vulnerability matched from the product alone:
	// its record names the product with no release, so no version was held
	// against it. Only a record known to be exploited is listed on so
	// little, with the condition that says so (Vulnerability.Condition).
	// It is a weaker lead than a version match, and never a finding.
	MatchProduct = "product"
)

// Output formats WriteReport accepts.
const (
	// FormatText is the readable report.
	FormatText = "text"
	// FormatJSONLines is one JSON object per line: each reported port, then
	// each host, then each caveat of the run.
	FormatJSONLines = "jsonl"
	// FormatXML is the XML document existing tools read.
	FormatXML = "xml"
	// FormatGrep is the line form for line tools: for each host a status
	// line, then one line with its ports.
	FormatGrep = "grep"
)

// Reasons a port is reported in its state, for Record.Reason.
const (
	// ReasonConnected marks an open port: the connection was accepted.
	ReasonConnected = "connected"
	// ReasonRefused marks a closed port: the connection was refused.
	ReasonRefused = "refused"
	// ReasonNoAnswer marks a filtered port: nothing answered before the timeout.
	ReasonNoAnswer = "no-answer"
	// ReasonUnreachable marks a filtered port: the network reported the
	// address or port unreachable, in a way that does not say how (an
	// operating system's error number after an ordinary socket, or an
	// ICMP code no standard defines). A report RaadMap read itself names
	// its code instead (UnreachableReason).
	ReasonUnreachable = "unreachable"
	// ReasonSynAck marks a port a half-open scan found open: it answered
	// the SYN with a SYN-ACK.
	ReasonSynAck = "syn-ack"
	// ReasonReset marks a port a half-open scan found closed: it answered
	// the SYN with a reset.
	ReasonReset = "reset"
	// ReasonUDPResponse marks an open UDP port: it answered the request it
	// was sent.
	ReasonUDPResponse = "udp-response"
	// ReasonPortUnreachable marks a closed UDP port: the host reported that
	// nothing listens on it (ICMP "port unreachable"). Under the IP protocol
	// scan it marks UDP as spoken: the host's UDP said so.
	ReasonPortUnreachable = "port-unreachable"
	// ReasonResetWindow marks a port a window scan (-sW) found open: its
	// reset offered a receive window.
	ReasonResetWindow = "reset-window"
	// ReasonInitAck marks an SCTP port found open: it answered the INIT
	// with an INIT-ACK.
	ReasonInitAck = "init-ack"
	// ReasonAbort marks an SCTP port found closed: it answered the INIT
	// with an ABORT.
	ReasonAbort = "abort"
	// ReasonProtocolResponse marks an IP protocol found spoken: the host
	// answered the probe in that protocol.
	ReasonProtocolResponse = "protocol-response"
	// ReasonProtocolUnreachable marks an IP protocol found not spoken: the
	// host reported it unreachable (ICMP "protocol unreachable", or in IPv6
	// an unrecognised next header).
	ReasonProtocolUnreachable = "protocol-unreachable"
	// ReasonEchoReply, ReasonTimestampReply and ReasonMaskReply mark a
	// host that answered an ICMP echo, timestamp or address mask request
	// of host discovery (Host.FoundReason).
	ReasonEchoReply      = "echo-reply"
	ReasonTimestampReply = "timestamp-reply"
	ReasonMaskReply      = "address-mask-reply"
)

// Reasons for a port filtered by an ICMP "destination unreachable" report,
// each named by the report's code: in IPv4 the codes of RFC 792, RFC 1122
// section 3.2.2.1 and RFC 1812 section 5.2.7.1, in IPv6 those of RFC 4443
// section 3.1. Code 2 of IPv4 is ReasonProtocolUnreachable, and the port
// unreachable code of either family is ReasonPortUnreachable.
const (
	// ReasonNetUnreachable is IPv4 code 0: no route to the network.
	ReasonNetUnreachable = "net-unreachable"
	// ReasonHostUnreachable is IPv4 code 1: the host cannot be reached.
	ReasonHostUnreachable = "host-unreachable"
	// ReasonFragmentationNeeded is IPv4 code 4: the packet needed to be
	// split and its header forbade it.
	ReasonFragmentationNeeded = "fragmentation-needed"
	// ReasonSourceRouteFailed is IPv4 code 5: a source route failed.
	ReasonSourceRouteFailed = "source-route-failed"
	// ReasonNetUnknown is IPv4 code 6: the network is not known.
	ReasonNetUnknown = "net-unknown"
	// ReasonHostUnknown is IPv4 code 7: the host is not known.
	ReasonHostUnknown = "host-unknown"
	// ReasonHostIsolated is IPv4 code 8: the source host is isolated.
	ReasonHostIsolated = "host-isolated"
	// ReasonNetProhibited is IPv4 code 9: communication with the network
	// is administratively prohibited.
	ReasonNetProhibited = "net-prohibited"
	// ReasonHostProhibited is IPv4 code 10: communication with the host
	// is administratively prohibited.
	ReasonHostProhibited = "host-prohibited"
	// ReasonNetUnreachableTOS is IPv4 code 11: the network is unreachable
	// for the type of service asked for.
	ReasonNetUnreachableTOS = "net-unreachable-tos"
	// ReasonHostUnreachableTOS is IPv4 code 12: the host is unreachable
	// for the type of service asked for.
	ReasonHostUnreachableTOS = "host-unreachable-tos"
	// ReasonAdminProhibited is IPv4 code 13 and IPv6 code 1: a filter
	// prohibits the communication.
	ReasonAdminProhibited = "admin-prohibited"
	// ReasonPrecedenceViolation is IPv4 code 14: the host refused the
	// packet's precedence.
	ReasonPrecedenceViolation = "precedence-violation"
	// ReasonPrecedenceCutoff is IPv4 code 15: the packet's precedence was
	// below the network's cutoff.
	ReasonPrecedenceCutoff = "precedence-cutoff"
	// ReasonNoRoute is IPv6 code 0: no route to the destination.
	ReasonNoRoute = "no-route"
	// ReasonBeyondScope is IPv6 code 2: the destination is beyond the
	// scope of the source address.
	ReasonBeyondScope = "beyond-scope"
	// ReasonAddressUnreachable is IPv6 code 3: the address is unreachable.
	ReasonAddressUnreachable = "address-unreachable"
	// ReasonSourcePolicy is IPv6 code 5: the source address failed an
	// ingress or egress policy.
	ReasonSourcePolicy = "source-policy-failed"
	// ReasonRejectRoute is IPv6 code 6: a route to the destination rejects
	// it.
	ReasonRejectRoute = "reject-route"
)

// unreachableV4 and unreachableV6 are the reasons of the "destination
// unreachable" codes, by code.
var (
	unreachableV4 = [...]string{
		ReasonNetUnreachable, ReasonHostUnreachable, ReasonProtocolUnreachable, ReasonPortUnreachable,
		ReasonFragmentationNeeded, ReasonSourceRouteFailed, ReasonNetUnknown, ReasonHostUnknown,
		ReasonHostIsolated, ReasonNetProhibited, ReasonHostProhibited, ReasonNetUnreachableTOS,
		ReasonHostUnreachableTOS, ReasonAdminProhibited, ReasonPrecedenceViolation, ReasonPrecedenceCutoff,
	}
	unreachableV6 = [...]string{
		ReasonNoRoute, ReasonAdminProhibited, ReasonBeyondScope, ReasonAddressUnreachable,
		ReasonPortUnreachable, ReasonSourcePolicy, ReasonRejectRoute,
	}
)

// UnreachableReason names the reason of a port filtered by an ICMP
// "destination unreachable" report with the given code, in IPv6 when v6
// is set: ReasonAdminProhibited for IPv4 code 13, and so on. A code no
// standard defines is ReasonUnreachable.
func UnreachableReason(v6 bool, code uint8) string {
	table := unreachableV4[:]
	if v6 {
		table = unreachableV6[:]
	}
	if int(code) < len(table) {
		return table[code]
	}
	return ReasonUnreachable
}

// Methods of host discovery that found an address up, for Host.FoundBy.
const (
	// FoundConnection is a connection to a discovery port (-PS).
	FoundConnection = "connection"
	// FoundSYN is a SYN to a discovery port (-PS, in a run that sends
	// packets of RaadMap's own making).
	FoundSYN = "syn"
	// FoundACK is a TCP ACK (-PA).
	FoundACK = "ack"
	// FoundUDP is a UDP datagram (-PU).
	FoundUDP = "udp"
	// FoundSCTP is an SCTP INIT (-PY).
	FoundSCTP = "sctp-init"
	// FoundEcho is an ICMP echo request of RaadMap's own making (-PE to a
	// target not on an attached network).
	FoundEcho = "echo"
	// FoundTimestamp is an ICMP timestamp request (-PP).
	FoundTimestamp = "timestamp"
	// FoundMask is an ICMP address mask request (-PM).
	FoundMask = "address-mask"
	// FoundAssumed is no method at all: host discovery was skipped (-Pn),
	// so the address was scanned as up, and it answered nothing. Its
	// reason is ReasonSkipDiscovery.
	FoundAssumed = "assumed"
)

// ReasonSkipDiscovery is the reason of an address up because -Pn said so
// (FoundAssumed).
const ReasonSkipDiscovery = "skip-discovery"

// Ways local network discovery found a device, for Neighbour.Methods.
const (
	// MethodNeighbourTable marks a device whose hardware address the
	// operating system resolved: it answered address resolution, which a
	// device does even when it filters every port.
	MethodNeighbourTable = "neighbour-table"
	// MethodEcho marks a device that answered an echo request.
	MethodEcho = "echo"
	// MethodConnection marks a device that accepted or refused a connection.
	MethodConnection = "connection"
	// MethodMulticast marks a device that answered a multicast query on the
	// local network.
	MethodMulticast = "multicast"
	// MethodDatagram marks a device that answered an ordinary datagram by
	// reporting that nothing listens on the port it was sent to.
	MethodDatagram = "datagram"
	// MethodNeighbourCache marks a device whose hardware address the
	// operating system held from before the scan and that gave no answer
	// during it. The device was on the network recently and may have left,
	// so on its own this method does not make an address up.
	MethodNeighbourCache = "neighbour-cache"
)

// Where a device's name came from, for DeviceName.Source.
const (
	// NameReverseDNS is a name the address resolves back to.
	NameReverseDNS = "reverse-dns"
	// NameMDNS is a name the device answered a multicast DNS query with
	// (RFC 6762).
	NameMDNS = "mdns"
	// NameNetBIOS is a name from the device's NetBIOS name table (RFC 1002).
	NameNetBIOS = "netbios"
	// NameUPnP is the friendly name in the device's UPnP description.
	NameUPnP = "upnp"
)

// Kinds of hardware address, for Neighbour.AddressKind.
const (
	// AddressUniversal is an address from a block the IEEE assigned to a
	// maker, so the maker can be looked up.
	AddressUniversal = "universal"
	// AddressLocal is a locally administered address: set by software or
	// randomised for privacy, so it names no maker.
	AddressLocal = "local"
)

// Report is everything one scan produced, for the formats written when the
// scan ends.
type Report struct {
	// Version is RaadMap's version.
	Version string
	// Args is the command line as it was given.
	Args []string
	// Started and Finished bound the scan.
	Started  time.Time
	Finished time.Time
	// Stats holds the totals and one Host per address (Stats.HostDetails).
	Stats Stats
	// Records holds one entry per reported port.
	Records []Record
	// Scan is how the state of each TCP port was learnt: ScanConnect,
	// which the empty value also means, ScanSYN, ScanACK, ScanWindow or
	// ScanMaimon. It chooses the reason
	// a format gives for TCP ports it counts without listing, and what it
	// says shows a host to be up. UDP ports are always scanned one way.
	Scan string
	// ScannedPorts lists the TCP port numbers tried on every address. It is
	// optional: the XML report uses it to name the ports scanned and the
	// ports it does not list, and leaves those attributes empty without it.
	ScannedPorts []int
	// ScannedUDPPorts lists the UDP port numbers tried on every address,
	// used as ScannedPorts is. Empty when the scan tried no UDP port.
	ScannedUDPPorts []int
	// ScannedSCTPPorts are the SCTP ports the scan tried, used as
	// ScannedPorts is; empty when it tried none.
	ScannedSCTPPorts []int
	// ScannedProtocols are the IP protocol numbers the scan tried, used as
	// ScannedPorts is; empty when it tried none.
	ScannedProtocols []int
	// Notes are closing remarks about the scan as a whole, in RaadMap's
	// own words and never a service's: for example how to build the
	// vulnerability index when there is none, or the notices the sources of
	// vulnerability data ask for. The text report prints each as a
	// paragraph after its totals; the other formats leave them out.
	Notes []string
	// Caveats say what can have left the results incomplete: for example
	// that rows of the neighbour table could not be read, so a device may
	// have been missed. The text report prints each as a closing note,
	// before Notes; the JSON lines and the XML document carry each as an
	// entry of the run; the line form, which carries no notes, leaves them
	// out. See caveat.go.
	Caveats []Caveat
	// Plan identifies what the scan was asked to do: its targets, its ports
	// and every option that shapes a result, as one short code (see
	// cli.Plan.Digest). The JSON lines carry it on their first line, where
	// a run given the file with --resume checks that it continues the same
	// scan. The other formats leave it out.
	Plan string
	// Stylesheet is the address of an XSL stylesheet the XML document
	// names for a reader that wants to show it as a page, or "" for none.
	// The other formats take no notice.
	Stylesheet string
	// SourceNotices are the notices the sources of the data a report shows
	// ask a program to show with it, in the sources' own words. Each is
	// also one of Notes, so every format that prints the notes prints it.
	// The HTML report alone reads this list: it gives the notices a section
	// of their own and leaves them out of its notes.
	SourceNotices []string
}

// Host is what the scan learned about one address as a whole.
type Host struct {
	// IP is the address scanned.
	IP string `json:"ip"`
	// Name is the name the operator gave for the address, when it was a name.
	Name string `json:"name,omitempty"`
	// ReverseNames are the names the address resolves back to.
	ReverseNames []string `json:"reverse_names,omitempty"`
	// Up reports that the address answered: a connection attempt, whether
	// the port was open or refused, a UDP port that answered or was reported
	// closed, or one of the methods of local network discovery (see
	// Neighbour.Methods). With host discovery skipped (-Pn) every address
	// scanned is up, as the operator said, whether it answered or not;
	// FoundBy is FoundAssumed for one that answered nothing.
	Up bool `json:"up"`
	// LatencyMS is the median time an answer took, in milliseconds; zero
	// when nothing that can be timed answered.
	LatencyMS float64 `json:"latency_ms,omitempty"`
	// FoundBy is the method of host discovery whose answer first showed
	// the address up (see the Found constants), or FoundAssumed for an
	// address -Pn had scanned as up that answered nothing. It is empty
	// when host discovery was skipped or left out and the address
	// answered, or it was local network discovery that found the address
	// (Neighbour).
	FoundBy string `json:"found_by,omitempty"`
	// FoundReason is the answer that method drew, in the words of a port's
	// reason ("reset", "echo-reply"); empty when FoundBy is.
	FoundReason string `json:"found_reason,omitempty"`
	// Open, Closed and Filtered count this address's TCP ports by outcome.
	// A closed port refused the connection; a filtered port gave no answer
	// before the timeout or the network reported it unreachable.
	Open     int `json:"open"`
	Closed   int `json:"closed"`
	Filtered int `json:"filtered"`
	// Unfiltered counts the TCP ports an ACK scan reached; zero after any
	// other scan.
	Unfiltered int `json:"unfiltered,omitempty"`
	// OpenFiltered counts the TCP ports a FIN-ACK scan drew no answer
	// from; zero after any other scan.
	OpenFiltered int `json:"open_filtered,omitempty"`
	// UDP counts this address's UDP ports by outcome; nil when the scan
	// tried no UDP port.
	UDP *PortCounts `json:"udp,omitempty"`
	// SCTP counts this address's SCTP ports by outcome; nil when the scan
	// tried none.
	SCTP *PortCounts `json:"sctp,omitempty"`
	// Protocols counts this address's IP protocols by outcome; nil when
	// the scan tried none.
	Protocols *PortCounts `json:"ip_protocols,omitempty"`
	// Rejected counts, by transport (ProtocolTCP, ProtocolUDP,
	// ProtocolSCTP, ProtocolIP) and then by reason, the filtered ports
	// the network answered for with a report rather than silence: an ICMP
	// reject named by its code (UnreachableReason), or ReasonUnreachable.
	// Listed ports carry the same reason on their own records. Nil when no
	// port was rejected.
	Rejected map[string]map[string]int `json:"rejected,omitempty"`
	// Route is the route traced to the address (--traceroute); nil when
	// none was asked for or the address was not up.
	Route *Route `json:"route,omitempty"`
	// OS lists the operating systems this address's services stated, most
	// often stated first. It is what the services say, not a measurement.
	OS []string `json:"os,omitempty"`
	// OSCPE holds the product identifiers (CPE 2.3) for OS, where known.
	OSCPE []string `json:"os_cpe,omitempty"`
	// Neighbour is what local network discovery learned about the address,
	// when it is on a network this machine is directly attached to; nil
	// otherwise.
	Neighbour *Neighbour `json:"neighbour,omitempty"`
	// Wait is what the adaptive wait learned of the address: how quickly
	// it answers and how long each of its ports was then waited for. It is
	// nil unless the scan was asked to adapt its wait
	// (--initial-rtt-timeout, --min-rtt-timeout) and the address answered.
	Wait *AnswerWait `json:"answer_wait,omitempty"`
	// Unfinished reports that the scan was stopped before it was done with
	// the address: some of its ports may not have been tried, or the
	// identification of an open one was cut short. A run given the JSON
	// lines with --resume scans such an address again and takes every
	// other address as it stands.
	Unfinished bool `json:"unfinished,omitempty"`
	// Honeypot is set when the host shows enough signs of being a honeypot
	// to report it as a likely one (package honeypot); nil otherwise. It is
	// an assessment, never a finding of fact.
	Honeypot *Honeypot `json:"honeypot,omitempty"`
}

// Route is the route a trace found to one address, hop by hop.
type Route struct {
	// Protocol says what the trace sent: ProtocolTCP, ProtocolSCTP,
	// ProtocolUDP or RouteICMP. The probe is chosen from what the scan
	// learnt answers.
	Protocol string `json:"protocol"`
	// Probe names the probe within the protocol: RouteSYN, RouteACK or
	// RouteFINACK for TCP, RouteINIT for SCTP, RouteDatagram for UDP, and
	// RouteEcho, RouteTimestamp or RouteMask for ICMP.
	Probe string `json:"probe,omitempty"`
	// Port is the port the probes went to; zero for an ICMP query.
	Port int `json:"port,omitempty"`
	// Hops are the hops in order, the first router first and the address
	// itself last when it answered.
	Hops []Hop `json:"hops"`
	// Reached reports that the address itself answered: the last hop is
	// the address, and its TTL is the distance to it.
	Reached bool `json:"reached"`
}

// HopRTTDecimals is how many decimals of a millisecond a hop's round trip
// is given with, in every format: hundredths, as the XML layout writes it,
// so the readable report, the line form, the HTML report and the JSON
// lines show the same figure.
const HopRTTDecimals = 2

// hopRTTText is a hop's round trip for a person to read, with
// HopRTTDecimals decimals whatever the figure: "0.20 ms", "12.35 ms".
func hopRTTText(ms float64) string {
	return strconv.FormatFloat(ms, 'f', HopRTTDecimals, 64) + " ms"
}

// Hop is one hop of a route.
type Hop struct {
	// TTL is the time to live the probe left with: the hop's distance.
	TTL int `json:"ttl"`
	// IP is the address that answered at this distance, empty when none
	// answered.
	IP string `json:"ip,omitempty"`
	// RTTMS is how long its answer took, in milliseconds, to
	// HopRTTDecimals decimals.
	RTTMS float64 `json:"rtt_ms,omitempty"`
	// Names are the names the hop's address resolves back to.
	Names []string `json:"names,omitempty"`
}

// RouteICMP is Route.Protocol for a trace by an ICMP query.
const RouteICMP = "icmp"

// The probes a route is traced with (Route.Probe).
const (
	// RouteSYN is a TCP segment with SYN set.
	RouteSYN = "syn"
	// RouteACK is a TCP segment with ACK set alone.
	RouteACK = "ack"
	// RouteFINACK is a TCP segment with FIN and ACK set.
	RouteFINACK = "fin-ack"
	// RouteINIT is an SCTP INIT.
	RouteINIT = "init"
	// RouteDatagram is a UDP datagram.
	RouteDatagram = "datagram"
	// RouteEcho is an ICMP echo request.
	RouteEcho = "echo"
	// RouteTimestamp is an ICMP timestamp request.
	RouteTimestamp = "timestamp"
	// RouteMask is an ICMP address mask request.
	RouteMask = "address-mask"
)

// routeProbeWords are the words of each probe a route is traced with.
var routeProbeWords = map[string]string{
	RouteSYN:       "TCP SYN",
	RouteACK:       "TCP ACK",
	RouteFINACK:    "TCP FIN-ACK",
	RouteINIT:      "SCTP INIT",
	RouteDatagram:  "UDP",
	RouteEcho:      "echo request",
	RouteTimestamp: "timestamp request",
	RouteMask:      "address mask request",
}

// TracedBy says how the route was traced, in the words every format and
// message uses: "TCP SYN to port 80", "TCP ACK to port 80", "SCTP INIT to
// port 5060", "UDP to port 33434", "echo request". A route read from a
// file written before Probe existed was traced by a SYN for TCP, a
// datagram for UDP or an echo request for ICMP, the only probes then. A
// probe this version does not know is named by its protocol alone, so no
// text read from a file is repeated.
func (r Route) TracedBy() string {
	probe := r.Probe
	if probe == "" {
		probe = routeProbeBefore[r.Protocol]
	}
	words, known := routeProbeWords[probe]
	if !known {
		words = routeProtocolWords[r.Protocol]
	}
	if words == "" {
		words = "a probe"
	}
	if r.Port == 0 {
		return words
	}
	return fmt.Sprintf("%s to port %d", words, r.Port)
}

// routeProbeBefore is the probe of each protocol a route was traced with
// before Route.Probe was written.
var routeProbeBefore = map[string]string{ProtocolTCP: RouteSYN, ProtocolUDP: RouteDatagram, RouteICMP: RouteEcho}

// routeProtocolWords name a route's protocol when its probe is not known.
var routeProtocolWords = map[string]string{ProtocolTCP: "TCP", ProtocolSCTP: "SCTP", ProtocolUDP: "UDP", RouteICMP: "ICMP query"}

// Honeypot is the assessment that a host is likely a honeypot: a decoy
// that imitates services to watch the people who probe it. RaadMap
// reports it only as likely, with the reasons that led to it, because
// every sign it weighs can in principle be shown by a real host.
type Honeypot struct {
	// Confidence is ConfidenceLow, ConfidenceMedium or ConfidenceHigh.
	Confidence string `json:"confidence"`
	// Score is the signs' combined weight, between 0 and 1, to two places.
	Score float64 `json:"score"`
	// Programs names the honeypot programs whose defaults the host showed,
	// when its signs name any.
	Programs []string `json:"programs,omitempty"`
	// Reasons are the signs, strongest first, each a sentence in RaadMap's
	// words that may quote a port number or an operating system name a
	// service stated.
	Reasons []string `json:"reasons"`
}

// Confidence bands of a Honeypot assessment.
const (
	ConfidenceLow    = "low"
	ConfidenceMedium = "medium"
	ConfidenceHigh   = "high"
)

// AnswerWait is what the adaptive wait learned of one address. The
// figures are those of TCP's own timer (RFC 6298 section 2): a smoothed
// round-trip time, its variance, and the wait worked out from the two.
type AnswerWait struct {
	// SmoothedMS is the smoothed round-trip time and VarianceMS its
	// variance, in milliseconds.
	SmoothedMS float64 `json:"smoothed_ms"`
	VarianceMS float64 `json:"variance_ms"`
	// TimeoutMS is how long a port of the address was waited for when the
	// scan ended, in milliseconds: the smoothed time plus four times the
	// variance, kept between the least and the longest wait asked for.
	TimeoutMS float64 `json:"timeout_ms"`
	// Samples is how many answers the figures were learnt from.
	Samples int `json:"samples"`
}

// Neighbour is what local network discovery learned about a device on a
// network this machine is directly attached to. Every text field that a
// device supplied (names, maker, model, services, workgroup) is untrusted
// and is cleaned by the report writers like any other service text.
//
// A Host carries it in its Neighbour field; docs/OUTPUT.md shows where each
// format puts it.
type Neighbour struct {
	// HardwareAddress is the device's link-layer address in lower case with
	// colons, for example "3c:22:fb:01:02:03".
	HardwareAddress string `json:"hardware_address,omitempty"`
	// AddressKind says whether HardwareAddress was assigned by a maker or
	// set locally; see AddressUniversal and AddressLocal.
	AddressKind string `json:"address_kind,omitempty"`
	// Vendor is the organisation the IEEE registry assigns the address
	// block to. Empty for a local address, and when the user has not
	// downloaded the registry.
	Vendor string `json:"vendor,omitempty"`
	// Interface is the local network interface the device was seen on.
	Interface string `json:"interface,omitempty"`
	// Methods lists how the device was found, in the order tried; see the
	// Method constants.
	Methods []string `json:"methods,omitempty"`
	// Names are the names the device goes by, each with where it came from.
	Names []DeviceName `json:"names,omitempty"`
	// Maker and Model are what the device's own description states.
	Maker string `json:"maker,omitempty"`
	Model string `json:"model,omitempty"`
	// Services are the service types the device announces on the local
	// network, for example "_ipp._tcp". Bounded.
	Services []string `json:"services,omitempty"`
	// Workgroup is the workgroup or domain in the device's NetBIOS name
	// table.
	Workgroup string `json:"workgroup,omitempty"`
}

// DeviceName is one name a device goes by and where it came from.
type DeviceName struct {
	// Name is the name as the source gave it.
	Name string `json:"name"`
	// Source says where the name came from; see the Name constants.
	Source string `json:"source"`
}

// SSHInfo is what an SSH server states before any sign-in (RFC 4253).
type SSHInfo struct {
	// Protocol is the protocol version from the identification string, for
	// example "2.0".
	Protocol string `json:"protocol,omitempty"`
	// Software is the software version field as sent, for example
	// "OpenSSH_9.6p1".
	Software string `json:"software,omitempty"`
	// Comment is the optional comment field as sent, for example "Debian-4".
	Comment string `json:"comment,omitempty"`
	// Distribution and PackageRevision are read from Comment when a
	// distribution's build names itself there.
	Distribution    string `json:"distribution,omitempty"`
	PackageRevision string `json:"package_revision,omitempty"`
	// The algorithm lists the server offers in its key exchange message
	// (RFC 4253 section 7.1), in the server's order of preference.
	KeyExchange []string `json:"key_exchange,omitempty"`
	HostKeys    []string `json:"host_keys,omitempty"`
	Ciphers     []string `json:"ciphers,omitempty"`
	MACs        []string `json:"macs,omitempty"`
	Compression []string `json:"compression,omitempty"`
}

// HTTPInfo is what a web server's answers state about it and the application
// behind it.
type HTTPInfo struct {
	// Status is the status code of the answer to GET /.
	Status int `json:"status,omitempty"`
	// Title is the page's title element, trimmed and bounded.
	Title string `json:"title,omitempty"`
	// Server, PoweredBy and ContentType are the response headers of those
	// names, as sent.
	Server      string `json:"server,omitempty"`
	PoweredBy   string `json:"powered_by,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	// Generator is the page's generator meta element, where present.
	Generator string `json:"generator,omitempty"`
	// Location is where a redirect answer points.
	Location string `json:"location,omitempty"`
	// Methods are the request methods the server says it allows, from its
	// answer to OPTIONS.
	Methods []string `json:"methods,omitempty"`
	// Headers holds further response headers worth reporting (for example
	// the security headers present), by canonical name. Bounded.
	Headers map[string]string `json:"headers,omitempty"`
}

// Vulnerability is one published vulnerability that may apply to a product
// and version the port names.
type Vulnerability struct {
	// ID is the public identifier, for example "CVE-2024-6387".
	ID string `json:"id"`
	// Severity is the published band: "critical", "high", "medium" or "low".
	Severity string `json:"severity,omitempty"`
	// Score is the published base score, 0 to 10.
	Score float64 `json:"score,omitempty"`
	// KnownExploited reports that the vulnerability is in the public
	// catalogue of vulnerabilities known to be exploited.
	KnownExploited bool `json:"known_exploited,omitempty"`
	// Likelihood is the published probability of exploitation in the next 30
	// days, 0 to 1.
	Likelihood float64 `json:"likelihood,omitempty"`
	// Match says how the vulnerability was matched: MatchVersion or
	// MatchProduct.
	Match string `json:"match"`
	// Confirmed is false for every match made without testing the service.
	Confirmed bool `json:"confirmed"`
	// Published is the date the vulnerability was published, YYYY-MM-DD.
	Published string `json:"published,omitempty"`
	// Summary is the first sentence of the published description, bounded.
	Summary string `json:"summary,omitempty"`
	// Product names the product the vulnerability is published for, as the
	// record names it: Record.Product or the front server in Record.Via. It
	// is set on every entry of a port that names more than one product, and
	// empty when the port names one.
	Product string `json:"product,omitempty"`
	// Scope says which part of the product the published description names,
	// when that is not the service itself: ScopeClient, or ScopeModulePrefix
	// followed by the modules. Empty means no narrower scope was read from
	// the description. See scope.go.
	Scope string `json:"scope,omitempty"`
	// Condition states, in RaadMap's own words, a condition the record is
	// published under that was neither established nor ruled out: for
	// example "applies only on Alpine, which this scan did not establish".
	// It is set only on a match known to be exploited, which is listed
	// whatever its condition; any other record with an open condition is
	// left out and counted. Empty means the match carries no open
	// condition.
	Condition string `json:"condition,omitempty"`
}
