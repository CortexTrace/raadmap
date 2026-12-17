package probe

import (
	"net/netip"
	"slices"
)

// This file holds the requests RaadMap sends to UDP ports. A UDP port that
// is open says nothing until it is sent something it understands, so each
// common UDP service is sent one request in its own protocol; a port with no
// known protocol is sent a datagram with nothing in it. Like the TCP probes,
// every request is one an ordinary client of the protocol sends, changes
// nothing on the server, and names the specification it was written from.

// Identifiers of the UDP requests, used by the fingerprint database.
const (
	IDUDPEmpty        = "udp-empty"
	IDUDPDNSVersion   = "udp-dns-version-bind"
	IDUDPMDNSServices = "udp-mdns-services"
	IDUDPNTPClient    = "udp-ntp-client"
	IDUDPSNMPv2cGet   = "udp-snmp-v2c-get"
	IDUDPSNMPv1Get    = "udp-snmp-v1-get"
	IDUDPSNMPv3Engine = "udp-snmp-v3-discovery"
	IDUDPNBNSStatus   = "udp-nbns-node-status"
	IDUDPSSDPSearch   = "udp-ssdp-search"
	IDUDPMemcachedVer = "udp-memcached-version"
	IDUDPIKEInit      = "udp-ike-sa-init"
	IDUDPIKEInitNATT  = "udp-ike-sa-init-nat-t"
	IDUDPTFTPRead     = "udp-tftp-read"
	IDUDPSTUNBinding  = "udp-stun-binding"
)

// Names of the services the UDP requests speak.
const (
	serviceDNS  = "dns"
	serviceMDNS = "mdns"
	serviceNTP  = "ntp"
	serviceSNMP = "snmp"
	serviceNBNS = "netbios-ns"
	serviceSSDP = "ssdp"
	serviceIKE  = "ike"
	serviceTFTP = "tftp"
	serviceSTUN = "stun"
)

// The UDP ports the requests are sent to, each the IANA registration of its
// service unless marked otherwise.
const (
	udpPortDNS       = 53
	udpPortTFTP      = 69
	udpPortNTP       = 123
	udpPortNBNS      = 137
	udpPortSNMP      = 161
	udpPortIKE       = 500
	udpPortSSDP      = 1900
	udpPortSTUN      = 3478
	udpPortIKENATT   = 4500
	udpPortMDNS      = 5353
	udpPortMemcached = 11211
)

// MaxDatagramAnswer is how many bytes of one UDP answer RaadMap keeps: the
// payload of an Ethernet frame, which no answer to these requests exceeds
// without being cut by the server first.
const MaxDatagramAnswer = 1500

// Datagram is one request RaadMap may send to a UDP port.
type Datagram struct {
	// ID names the request in the database.
	ID string
	// Service is the protocol the request speaks; empty for the datagram
	// with nothing in it.
	Service string
	// Spec is the document the request follows.
	Spec string
	// Ports are the ports the request is sent to.
	Ports []int
	// AnyPort means the protocol answers from a port of the server's own
	// choosing and not from the port the request was sent to, as TFTP does
	// (RFC 1350 section 4), so the answer is accepted from any port of the
	// address.
	AnyPort bool
	// Build returns the bytes to send to a server at the given address.
	Build func(to netip.AddrPort) []byte
}

// fixed returns a Build function for a request that is the same for every
// server.
func fixed(build func() []byte) func(netip.AddrPort) []byte {
	return func(netip.AddrPort) []byte { return build() }
}

// emptyDatagram is sent to a port no request is known for.
var emptyDatagram = Datagram{
	ID:    IDUDPEmpty,
	Spec:  "RFC 768 (a datagram with no data)",
	Build: fixed(func() []byte { return nil }),
}

// datagrams lists every UDP request, in the order tried on a port that
// several are sent to.
var datagrams = []Datagram{
	{
		ID: IDUDPDNSVersion, Service: serviceDNS, Ports: []int{udpPortDNS},
		Spec:  "RFC 1035 s4.1 and s4.2.1 (messages over UDP); version.bind CH TXT per RFC 4892 s2",
		Build: fixed(dnsVersionBindMessage),
	},
	{
		ID: IDUDPMDNSServices, Service: serviceMDNS, Ports: []int{udpPortMDNS},
		Spec:  "RFC 6762 s5.5 and s6.7 (a query sent straight to one responder), RFC 6763 s9 (service type enumeration)",
		Build: fixed(mdnsServicesQuery),
	},
	{
		ID: IDUDPNTPClient, Service: serviceNTP, Ports: []int{udpPortNTP},
		Spec:  "RFC 5905 s7.3 (packet header, client mode 3)",
		Build: fixed(ntpClientRequest),
	},
	{
		ID: IDUDPSNMPv2cGet, Service: serviceSNMP, Ports: []int{udpPortSNMP},
		Spec:  "RFC 1901 s3 (SNMPv2c message), RFC 3416 s3 and s4.2.1 (GetRequest), RFC 3418 s2 (sysDescr, sysObjectID)",
		Build: fixed(func() []byte { return snmpCommunityGet(snmpVersion2c) }),
	},
	{
		ID: IDUDPSNMPv3Engine, Service: serviceSNMP, Ports: []int{udpPortSNMP},
		Spec:  "RFC 3412 s6 (SNMPv3 message), RFC 3414 s4 (discovery of the engine ID), RFC 5343 s3 (discovery needs no community and no user)",
		Build: fixed(snmpV3Discovery),
	},
	{
		ID: IDUDPSNMPv1Get, Service: serviceSNMP, Ports: []int{udpPortSNMP},
		Spec:  "RFC 1157 s4 (SNMPv1 message and GetRequest), RFC 3418 s2 (sysDescr, sysObjectID)",
		Build: fixed(func() []byte { return snmpCommunityGet(snmpVersion1) }),
	},
	{
		ID: IDUDPNBNSStatus, Service: serviceNBNS, Ports: []int{udpPortNBNS},
		Spec:  "RFC 1002 s4.2.17 (node status request), RFC 1001 s14.1 (name encoding)",
		Build: fixed(nbnsNodeStatus),
	},
	{
		ID: IDUDPSSDPSearch, Service: serviceSSDP, Ports: []int{udpPortSSDP},
		Spec:  "UPnP Device Architecture 2.0 s1.3.2 (unicast M-SEARCH)",
		Build: ssdpSearch,
	},
	{
		ID: IDUDPMemcachedVer, Service: "memcached", Ports: []int{udpPortMemcached},
		Spec:  "memcached doc/protocol.txt, \"UDP protocol\" (frame header) and command \"version\"",
		Build: fixed(memcachedUDPVersion),
	},
	{
		ID: IDUDPIKEInit, Service: serviceIKE, Ports: []int{udpPortIKE},
		Spec:  "RFC 7296 s3.1 to s3.4 and s3.9 (IKE_SA_INIT request: header, SA, KE, Nonce)",
		Build: fixed(func() []byte { return ikeInit(false) }),
	},
	{
		ID: IDUDPIKEInitNATT, Service: serviceIKE, Ports: []int{udpPortIKENATT},
		Spec:  "RFC 7296 s3.1 (four zero octets before a message on port 4500) and s3.2 to s3.9",
		Build: fixed(func() []byte { return ikeInit(true) }),
	},
	{
		ID: IDUDPTFTPRead, Service: serviceTFTP, Ports: []int{udpPortTFTP}, AnyPort: true,
		Spec:  "RFC 1350 s4 (transfer identifiers) and s5 (read request, error packet)",
		Build: fixed(tftpReadRequest),
	},
	{
		ID: IDUDPSTUNBinding, Service: serviceSTUN, Ports: []int{udpPortSTUN},
		Spec:  "RFC 8489 s5 (message header) and s7 (Binding request)",
		Build: fixed(stunBindingRequest),
	},
	udpSIPOptions, udpIPMI, udpOpenVPN,
	udpKerberos, udpLDAPPing, udpLDAPRootDSE, udpKpasswd,
}

// Datagrams returns every UDP request the database may reference, the
// datagram with nothing in it first.
func Datagrams() []Datagram {
	return append([]Datagram{emptyDatagram}, datagrams...)
}

// EmptyDatagram returns the request sent to a port no protocol is known
// for: a datagram with no data.
func EmptyDatagram() Datagram { return emptyDatagram }

// DatagramsFor returns the requests that find out whether a UDP port is
// open, in the order tried: the ones written for the port, or the datagram
// with nothing in it when there is none. A port several requests are
// written for is sent one of them on each try.
func DatagramsFor(port int) []Datagram {
	var out []Datagram
	for _, d := range datagrams {
		if slices.Contains(d.Ports, port) {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return []Datagram{emptyDatagram}
	}
	return out
}

// OwnRequests reports whether at least one request is written for the UDP
// port, so that it is sent more than the datagram with nothing in it.
func OwnRequests(port int) bool {
	return DatagramsFor(port)[0].ID != IDUDPEmpty
}

// OffPortDatagrams returns the requests sent, when services are being
// identified, to a UDP port no request is written for: a port that stayed
// silent to the datagram with nothing in it, or answered only that. Each
// speaks a protocol that is often moved off its registered port (an SNMP
// agent run by an ordinary user, a resolver beside another, a STUN server
// on a media server's own port), and each meets the rules of every UDP
// request: it is the first message an ordinary client sends, carries no
// credential, changes nothing, and draws an answer no other protocol gives,
// so that a match names the protocol. SNMP is asked with the SNMPv3
// discovery message, which needs no community. They are listed in the
// order they are tried, one per pass, and a port that answers one is sent
// only the other requests of the protocol it answered (Companions).
func OffPortDatagrams() []Datagram {
	out := make([]Datagram, 0, len(offPortIDs))
	for _, id := range offPortIDs {
		if d, ok := DatagramByID(id); ok {
			out = append(out, d)
		}
	}
	return out
}

// offPortIDs are the off-port requests in the order they are tried: SNMP
// first, the protocol most often found away from its port, then DNS and
// STUN.
var offPortIDs = []string{IDUDPSNMPv3Engine, IDUDPDNSVersion, IDUDPSTUNBinding}

// Companions returns the other requests that speak the protocol of d, in
// the order they are tried on that protocol's own port: the requests sent
// next to a port once d has drawn an answer in that protocol.
func Companions(d Datagram) []Datagram {
	var out []Datagram
	for _, other := range datagrams {
		if other.Service == d.Service && other.ID != d.ID && d.Service != "" {
			out = append(out, other)
		}
	}
	return out
}

// DatagramByID returns the UDP request with the given ID.
func DatagramByID(id string) (Datagram, bool) {
	for _, d := range Datagrams() {
		if d.ID == id {
			return d, true
		}
	}
	return Datagram{}, false
}
