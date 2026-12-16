package output

import "time"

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
	// address or port unreachable.
	ReasonUnreachable = "unreachable"
)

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
	// ScannedPorts lists the port numbers tried on every address. It is
	// optional: the XML report uses it to name the ports scanned and the
	// ports it does not list, and leaves those attributes empty without it.
	ScannedPorts []int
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
	// the port was open or refused, or one of the methods of local network
	// discovery (see Neighbour.Methods).
	Up bool `json:"up"`
	// LatencyMS is the median time an answer took, in milliseconds; zero
	// when nothing that can be timed answered.
	LatencyMS float64 `json:"latency_ms,omitempty"`
	// Open, Closed and Filtered count this address's ports by outcome. A
	// closed port refused the connection; a filtered port gave no answer
	// before the timeout or the network reported it unreachable.
	Open     int `json:"open"`
	Closed   int `json:"closed"`
	Filtered int `json:"filtered"`
	// OS lists the operating systems this address's services stated, most
	// often stated first. It is what the services say, not a measurement.
	OS []string `json:"os,omitempty"`
	// OSCPE holds the product identifiers (CPE 2.3) for OS, where known.
	OSCPE []string `json:"os_cpe,omitempty"`
	// Neighbour is what local network discovery learned about the address,
	// when it is on a network this machine is directly attached to; nil
	// otherwise.
	Neighbour *Neighbour `json:"neighbour,omitempty"`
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
