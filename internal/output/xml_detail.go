package output

// This file holds RaadMap's own elements in the XML report: the detail the
// common layout has no place for. They live in RaadMap's namespace under the
// prefix "raad", so a reader of the common layout meets no name it knows and
// skips them. Every value is an attribute and no element carries text, so a
// stylesheet that copies the text of unknown elements prints nothing extra.
// Attribute names follow the JSON field names (docs/OUTPUT.md lists both).

// XMLNamespace is the namespace of RaadMap's own elements in the XML report.
// The number at its end changes if those elements ever change incompatibly.
const XMLNamespace = "https://github.com/CortexTrace/raadmap/xmlns/1"

// xmlTotals holds the scan's totals, under runstats: its ports by outcome,
// and the published vulnerability records that matched no port.
type xmlTotals struct {
	// Hosts is how many addresses were scanned and Ports how many ports on
	// each.
	Hosts int `xml:"hosts,attr"`
	Ports int `xml:"ports,attr"`
	// Open, Closed and Filtered count connection outcomes over the whole scan.
	Open     int `xml:"open,attr"`
	Closed   int `xml:"closed,attr"`
	Filtered int `xml:"filtered,attr"`
	// Conditional, RuledOutTotal and RuledOutKnownExploited are the sums,
	// over every port, of the raad:portdetail attributes of those names: the
	// records left out under a condition the scan left open, the records
	// the scan ruled out, and how many of the latter are known to be
	// exploited. They are the figures the readable report gives in its
	// closing notes. Each is written only when it is not zero.
	Conditional            int `xml:"conditional,attr,omitempty"`
	RuledOutTotal          int `xml:"ruled_out_total,attr,omitempty"`
	RuledOutKnownExploited int `xml:"ruled_out_known_exploited,attr,omitempty"`
	// Unfiltered and OpenFiltered count the TCP ports in the states only an
	// ACK scan and a FIN-ACK scan give; each is written only when it is not
	// zero.
	Unfiltered   int `xml:"unfiltered,attr,omitempty"`
	OpenFiltered int `xml:"open_filtered,attr,omitempty"`
	// UDP counts the UDP ports of the whole scan by outcome; absent when
	// the scan tried none. Ports, Open, Closed and Filtered above count
	// the TCP ports alone. SCTP and Protocols count the SCTP ports and the
	// IP protocols the same way.
	UDP       *xmlUDPCounts `xml:"raad:udp"`
	SCTP      *xmlUDPCounts `xml:"raad:sctp"`
	Protocols *xmlUDPCounts `xml:"raad:ip_protocols"`
}

// xmlUDPCounts counts the ports of a transport other than TCP by outcome
// (UDP, SCTP, or the IP protocols), for the whole scan under raad:totals
// and for one address under raad:hostdetail.
type xmlUDPCounts struct {
	// Ports is how many ports were tried on each address.
	Ports int `xml:"ports,attr"`
	// Open, Closed, Filtered and OpenFiltered are the PortCounts fields of
	// those names.
	Open         int `xml:"open,attr"`
	Closed       int `xml:"closed,attr"`
	Filtered     int `xml:"filtered,attr"`
	OpenFiltered int `xml:"open_filtered,attr"`
	// Untested is how many ports were never tried; written only when there
	// are any.
	Untested int `xml:"untested,attr,omitempty"`
}

// xmlCaveat is a Caveat: one thing that can have left the results of the
// run incomplete, under runstats.
type xmlCaveat struct {
	// The attributes are the Caveat fields of those names. UnreadRows and
	// Reason are written only when set.
	Kind       safeText `xml:"kind,attr"`
	UnreadRows int      `xml:"unread_rows,attr,omitempty"`
	Reason     safeText `xml:"reason,attr,omitempty"`
	Text       safeText `xml:"text,attr"`
}

// xmlHostDetail is the Host of an address, under host.
type xmlHostDetail struct {
	// Up, LatencyMS, Open, Closed and Filtered are the Host fields of those
	// names.
	Up        bool    `xml:"up,attr"`
	LatencyMS float64 `xml:"latency_ms,attr,omitempty"`
	Open      int     `xml:"open,attr"`
	Closed    int     `xml:"closed,attr"`
	Filtered  int     `xml:"filtered,attr"`
	// Unfiltered and OpenFiltered are the Host fields of those names,
	// written only when not zero.
	Unfiltered   int `xml:"unfiltered,attr,omitempty"`
	OpenFiltered int `xml:"open_filtered,attr,omitempty"`
	// FoundBy and FoundReason are the Host fields of those names, written
	// only when set.
	FoundBy     safeText `xml:"found_by,attr,omitempty"`
	FoundReason safeText `xml:"found_reason,attr,omitempty"`
	// Untested is how many of the scan's ports were never tried on the
	// address; written only when there are any.
	Untested int `xml:"untested,attr,omitempty"`
	// Unfinished is Host.Unfinished; written only when true.
	Unfinished bool `xml:"unfinished,attr,omitempty"`
	// UDP counts the address's UDP ports by outcome; absent when the scan
	// tried none. The attributes above count its TCP ports alone.
	UDP *xmlUDPCounts `xml:"raad:udp"`
	// SCTP and Protocols count its SCTP ports and IP protocols the same
	// way.
	SCTP      *xmlUDPCounts `xml:"raad:sctp"`
	Protocols *xmlUDPCounts `xml:"raad:ip_protocols"`
	// ReverseNames, OS and OSCPE are the Host lists of those names.
	ReverseNames []xmlNamed `xml:"raad:reverse_name"`
	OS           []xmlNamed `xml:"raad:stated_os"`
	OSCPE        []xmlNamed `xml:"raad:os_cpe"`
	// Neighbour is what local network discovery learned of the address.
	Neighbour *xmlNeighbour `xml:"raad:neighbour"`
	// Wait is what the adaptive wait learned of the address.
	Wait *xmlAnswerWait `xml:"raad:answer_wait"`
	// Honeypot is the assessment that the address is likely a honeypot.
	Honeypot *xmlHoneypot `xml:"raad:honeypot"`
}

// xmlAnswerWait is an AnswerWait, under raad:hostdetail.
type xmlAnswerWait struct {
	// The attributes are the AnswerWait fields of those names.
	SmoothedMS float64 `xml:"smoothed_ms,attr"`
	VarianceMS float64 `xml:"variance_ms,attr"`
	TimeoutMS  float64 `xml:"timeout_ms,attr"`
	Samples    int     `xml:"samples,attr"`
}

// xmlNeighbour is a Neighbour: a device on a network this machine is
// attached to. Its text comes from the device or from a registry keyed by
// it, and is untrusted like any service's.
type xmlNeighbour struct {
	// The attributes are the Neighbour fields of those names.
	HardwareAddress safeText `xml:"hardware_address,attr,omitempty"`
	AddressKind     safeText `xml:"address_kind,attr,omitempty"`
	Vendor          safeText `xml:"vendor,attr,omitempty"`
	Interface       safeText `xml:"interface,attr,omitempty"`
	Maker           safeText `xml:"maker,attr,omitempty"`
	Model           safeText `xml:"model,attr,omitempty"`
	Workgroup       safeText `xml:"workgroup,attr,omitempty"`
	// Methods lists how the device was found, Names the names it goes by
	// and Services the service types it announces.
	Methods  []xmlNamed      `xml:"raad:found_by"`
	Names    []xmlDeviceName `xml:"raad:device_name"`
	Services []xmlNamed      `xml:"raad:announced_service"`
}

// xmlDeviceName is one name a device goes by and where it came from.
type xmlDeviceName struct {
	Name   safeText `xml:"name,attr"`
	Source safeText `xml:"source,attr"`
}

// xmlNamed is one item of a list, carried in its name attribute.
type xmlNamed struct {
	Name safeText `xml:"name,attr"`
}

// named converts a list of strings to list items.
func named(list []string) []xmlNamed {
	out := make([]xmlNamed, len(list))
	for i, s := range list {
		out[i] = xmlNamed{Name: safeText(s)}
	}
	return out
}

// xmlPortDetail is what a Record holds beyond the common layout, under port.
type xmlPortDetail struct {
	// Service, ServiceGuess, Info, Reason and FingerprintID are the Record
	// fields of those names, exactly as the JSON lines carry them.
	Service       safeText `xml:"service,attr"`
	ServiceGuess  safeText `xml:"service_guess,attr,omitempty"`
	Info          safeText `xml:"info,attr,omitempty"`
	Reason        safeText `xml:"reason,attr,omitempty"`
	FingerprintID safeText `xml:"fingerprint_id,attr,omitempty"`
	// StoppedOnBudget is written only when true.
	StoppedOnBudget bool `xml:"stopped_on_budget,attr,omitempty"`
	// KeptToOwnProtocol is written only when true.
	KeptToOwnProtocol bool `xml:"kept_to_own_protocol,attr,omitempty"`
	// Via is the front server, when there is one.
	Via *xmlVia `xml:"raad:via"`
	// SSH, HTTP and TLS are what the service states.
	SSH  *xmlSSH  `xml:"raad:ssh"`
	HTTP *xmlHTTP `xml:"raad:http"`
	TLS  *xmlTLS  `xml:"raad:tls"`
	// CPE holds the product identifiers in CPE 2.3 form.
	CPE []xmlNamed `xml:"raad:cpe23"`
	// VulnerabilitiesMatched and VulnerabilitiesScoped are the Record
	// fields of those names: how many vulnerabilities matched in all, and
	// how many of them carry a scope. More matched than there are
	// raad:vulnerability elements means the list was cut.
	VulnerabilitiesMatched int `xml:"vulnerabilities_matched,attr,omitempty"`
	VulnerabilitiesScoped  int `xml:"vulnerabilities_scoped,attr,omitempty"`
	// Conditional is the Record field of that name: how many records were
	// left out for the port under a condition the scan left open. None of
	// them is listed and none is a match.
	Conditional int `xml:"conditional,attr,omitempty"`
	// RuledOutTotal is the Record field of that name: how many records the
	// scan ruled out for the port in all. RuledOutKnownExploited is how
	// many of those are known to be exploited: it is the number of
	// raad:ruled_out elements. Neither is part of a count of matches.
	RuledOutTotal          int `xml:"ruled_out_total,attr,omitempty"`
	RuledOutKnownExploited int `xml:"ruled_out_known_exploited,attr,omitempty"`
	// Vulnerabilities lists the vulnerabilities that may apply.
	Vulnerabilities []xmlVulnerability `xml:"raad:vulnerability"`
	// RuledOut lists, after the vulnerabilities that may apply, the records
	// known to be exploited whose condition the scan ruled out.
	RuledOut []xmlRuledOut `xml:"raad:ruled_out"`
	// Evidence quotes the answer behind the identification and Answers every
	// probe's answer when nothing specific matched.
	Evidence *xmlEvidence  `xml:"raad:evidence"`
	Answers  []xmlEvidence `xml:"raad:answer"`
}

// xmlVia is the front server of a port.
type xmlVia struct {
	Product       safeText `xml:"product,attr"`
	Version       safeText `xml:"version,attr,omitempty"`
	FingerprintID safeText `xml:"fingerprint_id,attr"`
}

// xmlSSH is an SSHInfo.
type xmlSSH struct {
	Protocol        safeText `xml:"protocol,attr,omitempty"`
	Software        safeText `xml:"software,attr,omitempty"`
	Comment         safeText `xml:"comment,attr,omitempty"`
	Distribution    safeText `xml:"distribution,attr,omitempty"`
	PackageRevision safeText `xml:"package_revision,attr,omitempty"`
	// The algorithm lists, each in the server's order of preference.
	KeyExchange []xmlKeyExchange `xml:"raad:key_exchange"`
	HostKeys    []xmlNamed       `xml:"raad:host_key"`
	Ciphers     []xmlNamed       `xml:"raad:cipher"`
	MACs        []xmlNamed       `xml:"raad:mac"`
	Compression []xmlNamed       `xml:"raad:compression"`
}

// xmlKeyExchange is one key exchange method an SSH server offers.
type xmlKeyExchange struct {
	Name safeText `xml:"name,attr"`
	// PostQuantum says whether the method uses a post-quantum algorithm.
	PostQuantum bool `xml:"post_quantum,attr"`
}

// xmlHTTP is an HTTPInfo.
type xmlHTTP struct {
	Status      int         `xml:"status,attr,omitempty"`
	Title       safeText    `xml:"title,attr,omitempty"`
	Server      safeText    `xml:"server,attr,omitempty"`
	PoweredBy   safeText    `xml:"powered_by,attr,omitempty"`
	ContentType safeText    `xml:"content_type,attr,omitempty"`
	Generator   safeText    `xml:"generator,attr,omitempty"`
	Location    safeText    `xml:"location,attr,omitempty"`
	Methods     []xmlNamed  `xml:"raad:method"`
	Headers     []xmlHeader `xml:"raad:header"`
}

// xmlHeader is one response header.
type xmlHeader struct {
	Name  safeText `xml:"name,attr"`
	Value safeText `xml:"value,attr"`
}

// xmlTLS is the TLS session of a port.
type xmlTLS struct {
	Version     safeText `xml:"version,attr"`
	CipherSuite safeText `xml:"cipher_suite,attr"`
	KeyExchange safeText `xml:"key_exchange,attr,omitempty"`
	// PostQuantum says whether the key exchange uses a post-quantum algorithm.
	PostQuantum bool            `xml:"post_quantum,attr"`
	ALPN        safeText        `xml:"alpn,attr,omitempty"`
	JARM        safeText        `xml:"jarm,attr,omitempty"`
	Certificate *xmlCertificate `xml:"raad:certificate"`
}

// xmlCertificate is the server's leaf certificate.
type xmlCertificate struct {
	Subject safeText `xml:"subject,attr"`
	Issuer  safeText `xml:"issuer,attr"`
	KeyType safeText `xml:"key_type,attr"`
	KeyBits int      `xml:"key_bits,attr,omitempty"`
	// NotBefore and NotAfter are written as RFC 3339 times in UTC.
	NotBefore  safeText   `xml:"not_before,attr"`
	NotAfter   safeText   `xml:"not_after,attr"`
	Expired    bool       `xml:"expired,attr"`
	SelfSigned bool       `xml:"self_signed,attr"`
	DNSNames   []xmlNamed `xml:"raad:dns_name"`
}

// xmlVulnerability is a Vulnerability.
type xmlVulnerability struct {
	ID             safeText `xml:"id,attr"`
	Severity       safeText `xml:"severity,attr,omitempty"`
	Score          float64  `xml:"score,attr,omitempty"`
	KnownExploited bool     `xml:"known_exploited,attr"`
	Likelihood     float64  `xml:"likelihood,attr,omitempty"`
	Match          safeText `xml:"match,attr"`
	// Confirmed is always written: false marks a lead no test confirmed.
	Confirmed bool     `xml:"confirmed,attr"`
	Published safeText `xml:"published,attr,omitempty"`
	Summary   safeText `xml:"summary,attr,omitempty"`
	// Product, Scope and Condition are written only when set: the product
	// the entry is for on a port that names more than one, the part of the
	// product the description names, and a condition the record is
	// published under that the scan neither established nor ruled out.
	Product   safeText `xml:"product,attr,omitempty"`
	Scope     safeText `xml:"scope,attr,omitempty"`
	Condition safeText `xml:"condition,attr,omitempty"`
}

// xmlRuledOut is a RuledOut: a record known to be exploited whose condition
// the scan ruled out. It is not a match, so it carries no match and no
// confirmed attribute.
type xmlRuledOut struct {
	ID       safeText `xml:"id,attr"`
	Severity safeText `xml:"severity,attr,omitempty"`
	Score    float64  `xml:"score,attr,omitempty"`
	// KnownExploited is true on every element.
	KnownExploited bool     `xml:"known_exploited,attr"`
	Likelihood     float64  `xml:"likelihood,attr,omitempty"`
	Published      safeText `xml:"published,attr,omitempty"`
	Summary        safeText `xml:"summary,attr,omitempty"`
	// Product and Scope are written only when set, as on raad:vulnerability.
	Product safeText `xml:"product,attr,omitempty"`
	Scope   safeText `xml:"scope,attr,omitempty"`
	// Condition is the condition the record is published under, and
	// RuledOutBy what ruled it out and who stated it. Both are always
	// written.
	Condition  safeText `xml:"condition,attr"`
	RuledOutBy safeText `xml:"ruled_out_by,attr"`
}

// xmlEvidence is an Evidence: a quoted answer, which is untrusted.
type xmlEvidence struct {
	Label     safeText   `xml:"label,attr,omitempty"`
	Probe     safeText   `xml:"probe,attr"`
	OverTLS   bool       `xml:"over_tls,attr,omitempty"`
	Data      quotedText `xml:"data,attr"`
	Truncated bool       `xml:"truncated,attr"`
}
