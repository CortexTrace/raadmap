package output

import "encoding/xml"

// This file holds the types the XML report is encoded from. The layout is the
// one tools that read scan results already expect; its element and attribute
// names are those of a result file, never taken from another scanner's
// source or document type definition (see CLEAN_ROOM.md).
// What RaadMap knows beyond that layout is carried in elements of its own
// namespace, declared in xml_detail.go.

// safeText is a value bound for the XML document, exactly as it arrived. It
// sanitises itself when it is encoded (see Sanitise), so no character that
// is illegal in XML, and no control character, can reach the document
// through any field of this type. Every string in these types is a safeText
// or a quotedText; a test refuses a plain string.
type safeText string

// MarshalText returns the sanitised text for the encoder to escape.
func (t safeText) MarshalText() ([]byte, error) {
	return []byte(Sanitise(string(t))), nil
}

// quotedText is an answer the scanner quoted already (see Quote), bound for
// the XML document. Its backslashes are those of its escapes, so they are
// not doubled again; it goes through Printable when it is encoded, which
// holds whatever else a record filled by hand may carry.
type quotedText string

// MarshalText returns the quoted answer for the encoder to escape.
func (t quotedText) MarshalText() ([]byte, error) {
	return []byte(Printable(string(t))), nil
}

// xmlRun is the root of the document: one scan.
type xmlRun struct {
	XMLName xml.Name `xml:"nmaprun"`
	// Scanner names the program that wrote the document.
	Scanner safeText `xml:"scanner,attr"`
	// Args is the command line as it was given.
	Args safeText `xml:"args,attr"`
	// Start and StartText are when the scan started: seconds since 1970 and
	// the same moment in words.
	Start     int64    `xml:"start,attr"`
	StartText safeText `xml:"startstr,attr"`
	// Version is the scanner's version.
	Version safeText `xml:"version,attr"`
	// LayoutVersion is the version of the layout the document follows.
	LayoutVersion safeText `xml:"xmloutputversion,attr"`
	// DetailNamespace declares the prefix of RaadMap's own elements.
	DetailNamespace safeText `xml:"xmlns:raad,attr"`
	// ScanInfo says how the ports were scanned and which.
	ScanInfo []xmlScanInfo `xml:"scaninfo"`
	// Verbose and Debugging are the levels of extra output, which RaadMap
	// does not have; readers expect the elements.
	Verbose   xmlLevel `xml:"verbose"`
	Debugging xmlLevel `xml:"debugging"`
	// Hosts holds one element per address.
	Hosts []xmlHost `xml:"host"`
	// RunStats closes the document with the totals.
	RunStats xmlRunStats `xml:"runstats"`
}

// xmlScanInfo says how the ports were scanned.
type xmlScanInfo struct {
	// Type is the scan method and Protocol the transport.
	Type     safeText `xml:"type,attr"`
	Protocol safeText `xml:"protocol,attr"`
	// NumServices is how many ports were scanned on each address and
	// Services which, as ranges; Services is empty when the report does not
	// carry the list.
	NumServices int      `xml:"numservices,attr"`
	Services    safeText `xml:"services,attr"`
}

// xmlLevel is a verbosity or debugging level.
type xmlLevel struct {
	Level int `xml:"level,attr"`
}

// xmlHost is one address.
type xmlHost struct {
	// StartTime and EndTime bound the scan, in seconds since 1970.
	StartTime int64 `xml:"starttime,attr"`
	EndTime   int64 `xml:"endtime,attr"`
	// Status says whether the address answered.
	Status xmlStatus `xml:"status"`
	// Address is the address scanned.
	Address xmlAddress `xml:"address"`
	// HostNames lists the names of the address.
	HostNames xmlHostNames `xml:"hostnames"`
	// Ports holds the ports; absent when nothing is known of any.
	Ports *xmlPorts `xml:"ports,omitempty"`
	// Trace is the route traced to the address (--traceroute); absent when
	// none was traced.
	Trace *xmlTrace `xml:"trace,omitempty"`
	// Times carries the latency; absent when none was measured.
	Times *xmlTimes `xml:"times,omitempty"`
	// Detail is RaadMap's own detail about the address.
	Detail xmlHostDetail `xml:"raad:hostdetail"`
}

// xmlTrace is the route traced to an address: what was sent, then each hop
// that answered, nearest first. A hop that did not answer has no element;
// its distance is the gap in the ttl attributes.
type xmlTrace struct {
	// Port and Proto say what was sent: a port and "tcp", "sctp" or
	// "udp", or "icmp" with no port. Probe names the probe within the
	// protocol (Route.Probe), in RaadMap's own namespace.
	Port  int      `xml:"port,attr,omitempty"`
	Proto safeText `xml:"proto,attr"`
	Probe safeText `xml:"raad:probe,attr,omitempty"`
	// Hops are the hops that answered.
	Hops []xmlHop `xml:"hop"`
}

// xmlHop is one hop of a route: its distance, its address, the round trip
// of its answer in milliseconds and its first name.
type xmlHop struct {
	TTL    int      `xml:"ttl,attr"`
	IPAddr safeText `xml:"ipaddr,attr"`
	RTT    safeText `xml:"rtt,attr"`
	Host   safeText `xml:"host,attr,omitempty"`
}

// xmlStatus is whether an address answered and how that is known.
type xmlStatus struct {
	State     safeText `xml:"state,attr"`
	Reason    safeText `xml:"reason,attr"`
	ReasonTTL int      `xml:"reason_ttl,attr"`
}

// xmlAddress is an address and its family.
type xmlAddress struct {
	Addr     safeText `xml:"addr,attr"`
	AddrType safeText `xml:"addrtype,attr"`
}

// xmlHostNames lists the names of an address.
type xmlHostNames struct {
	Names []xmlHostName `xml:"hostname"`
}

// xmlHostName is one name of an address and where the name came from.
type xmlHostName struct {
	Name safeText `xml:"name,attr"`
	Type safeText `xml:"type,attr"`
}

// xmlPorts holds an address's ports: a count of those not listed, by state,
// then one element per listed port.
type xmlPorts struct {
	Extra []xmlExtraPorts `xml:"extraports"`
	Ports []xmlPort       `xml:"port"`
}

// xmlExtraPorts counts the ports in one state that are not listed.
type xmlExtraPorts struct {
	State safeText `xml:"state,attr"`
	Count int      `xml:"count,attr"`
	// Reasons says why the ports are in their state: one element for a
	// reason they share, or one for each reason with its own count.
	Reasons []xmlExtraReasons `xml:"extrareasons"`
}

// xmlExtraReasons says why the ports of an xmlExtraPorts are in their state.
type xmlExtraReasons struct {
	Reason safeText `xml:"reason,attr"`
	Count  int      `xml:"count,attr"`
	Proto  safeText `xml:"proto,attr"`
	// Ports names the ports as ranges, when the report carries the list of
	// ports scanned and one state alone accounts for those not listed.
	Ports safeText `xml:"ports,attr,omitempty"`
}

// xmlPort is one listed port.
type xmlPort struct {
	Protocol safeText `xml:"protocol,attr"`
	PortID   int      `xml:"portid,attr"`
	State    xmlState `xml:"state"`
	// Service is absent when the service is unknown and the port number
	// suggests none.
	Service *xmlService `xml:"service,omitempty"`
	// Detail is RaadMap's own detail about the port.
	Detail xmlPortDetail `xml:"raad:portdetail"`
}

// xmlState is a port's state and why it is in it.
type xmlState struct {
	State     safeText `xml:"state,attr"`
	Reason    safeText `xml:"reason,attr"`
	ReasonTTL int      `xml:"reason_ttl,attr"`
}

// xmlService is what runs on a port.
type xmlService struct {
	// Name is the protocol, or the guess from the port number.
	Name safeText `xml:"name,attr"`
	// Product and Version are from the matching fingerprint.
	Product safeText `xml:"product,attr,omitempty"`
	Version safeText `xml:"version,attr,omitempty"`
	// ExtraInfo holds the distribution build and Record.Info.
	ExtraInfo safeText `xml:"extrainfo,attr,omitempty"`
	// OSType is the operating system the service states.
	OSType safeText `xml:"ostype,attr,omitempty"`
	// Tunnel is set when the service runs inside TLS.
	Tunnel safeText `xml:"tunnel,attr,omitempty"`
	// Method says how Name was reached and Conf how far to trust it, 0 to 10.
	Method safeText `xml:"method,attr"`
	Conf   int      `xml:"conf,attr"`
	// CPE lists the product identifiers in their URI form.
	CPE []safeText `xml:"cpe"`
}

// xmlTimes carries an address's latency.
type xmlTimes struct {
	// SRTT is the median latency in microseconds, and RTTVar and To are
	// zero, when every port is waited for the same time; readers expect
	// the attributes all the same. When the wait adapts to the address
	// (Host.Wait), the three are the smoothed round-trip time, its
	// variance and the wait worked out from them, in microseconds.
	SRTT   int64 `xml:"srtt,attr"`
	RTTVar int64 `xml:"rttvar,attr"`
	To     int64 `xml:"to,attr"`
}

// xmlRunStats closes the document with when the scan ended and its totals.
type xmlRunStats struct {
	Finished xmlFinished  `xml:"finished"`
	Hosts    xmlHostCount `xml:"hosts"`
	// Totals is RaadMap's own count of ports by outcome.
	Totals xmlTotals `xml:"raad:totals"`
	// Caveats say what can have left the results incomplete; absent when
	// the run has none.
	Caveats []xmlCaveat `xml:"raad:caveat"`
}

// xmlFinished is when and how the scan ended.
type xmlFinished struct {
	// Time and TimeText are when the scan finished: seconds since 1970 and
	// the same moment in words.
	Time     int64    `xml:"time,attr"`
	TimeText safeText `xml:"timestr,attr"`
	// Summary is the closing sentence of the scan.
	Summary safeText `xml:"summary,attr"`
	// Elapsed is the scan's duration in seconds, with two decimals.
	Elapsed safeText `xml:"elapsed,attr"`
	// Exit is how the scan ended.
	Exit safeText `xml:"exit,attr"`
}

// xmlHostCount counts the addresses by whether they answered.
type xmlHostCount struct {
	Up    int `xml:"up,attr"`
	Down  int `xml:"down,attr"`
	Total int `xml:"total,attr"`
}
