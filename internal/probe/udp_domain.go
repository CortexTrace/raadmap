package probe

import (
	"encoding/binary"

	"github.com/cortextrace/raadmap/internal/probe/fields"
)

// This file holds the UDP requests of the services a Windows domain
// controller answers over UDP as well as over TCP: Kerberos, its password
// change service and the directory. Each is the request the TCP probe of
// the same service sends (microsoft.go, protocols.go) in the form its
// specification gives for a datagram. None carries a credential, and none
// changes anything on the server.

// UDP request identifiers of the domain controller's services.
const (
	IDUDPKerberos    = fields.ProbeUDPKerberos
	IDUDPKpasswd     = fields.ProbeUDPKpasswd
	IDUDPLDAPPing    = fields.ProbeUDPLDAPPing
	IDUDPLDAPRootDSE = fields.ProbeUDPLDAPRootDSE
)

// UDP ports of these services, the IANA registrations kerberos, kpasswd
// and ldap, each of which covers UDP as well as TCP.
const (
	udpPortKerberos = 88
	udpPortKpasswd  = 464
	udpPortLDAP     = 389
)

// Values of the LDAP ping ([MS-ADTS] 6.3.3 and 6.3.1.1).
const (
	// ldapPingMsgID is the message ID of the ping. A datagram carries one
	// request, so any number serves; RaadMap uses the one its TCP search
	// uses.
	ldapPingMsgID = ldapSearchMsgID
	// ldapEqualityMatch is the tag of an equalityMatch filter item, [3]
	// constructed (RFC 4511 s4.5.1.7), and ldapFilterAnd that of an and
	// filter, [0] constructed.
	ldapEqualityMatch = 0xA3
	ldapFilterAnd     = 0xA0
	// ldapPingNtVersion asks for the NETLOGON_SAM_LOGON_RESPONSE_EX form of
	// the answer: NETLOGON_NT_VERSION_5 (0x2) and NETLOGON_NT_VERSION_5EX
	// (0x4), as in the specification's own example of a ping.
	ldapPingNtVersion = 0x00000006
)

// ldapPingAttribute is the one attribute the ping asks for: the rootDSE
// attribute "Netlogon", which carries the domain controller's answer
// ([MS-ADTS] 3.1.1.3.2.14).
const ldapPingAttribute = "Netlogon"

// ldapRootDSEUDPAttributes are the root DSE attributes asked for over UDP.
// Over TCP RaadMap asks for every attribute; a datagram must hold the
// whole answer, so here it names the ones that identify the server
// ([MS-ADTS] 3.1.1.3.2; RFC 3045 for vendorName and vendorVersion).
var ldapRootDSEUDPAttributes = []string{
	"defaultNamingContext", "rootDomainNamingContext", "dnsHostName", "serverName",
	"ldapServiceName", "vendorName", "vendorVersion", "domainFunctionality",
	"forestFunctionality", "domainControllerFunctionality", "isGlobalCatalogReady",
	"supportedCapabilities",
}

// ldapPingMessage builds the LDAP ping: a base-scope search of the root
// DSE for the attribute Netlogon, whose filter is a one-level AND of
// equality tests ([MS-ADTS] 6.3.3). The filter names only NtVer: with no
// DnsDomain and no DomainGuid the domain controller answers for the
// domain it hosts by default ([MS-ADTS] 6.3.3.2), so the ping needs no
// knowledge of the target, and with no User it names no account.
func ldapPingMessage() []byte {
	ntVersion := binary.LittleEndian.AppendUint32(nil, ldapPingNtVersion)
	item := append(ber(berOctetString, []byte("NtVer")), ber(berOctetString, ntVersion)...)
	filter := ber(ldapFilterAnd, ber(ldapEqualityMatch, item))
	attrs := ber(berOctetString, []byte(ldapPingAttribute))
	return ldapSearchMessage(ldapPingMsgID, filter, attrs)
}

// ldapRootDSEDatagram builds the root DSE search RaadMap sends over TCP,
// for the identifying attributes alone (ldapRootDSEUDPAttributes), in one
// datagram. It takes the form a domain controller reads an LDAP ping in
// ([MS-ADTS] 6.3.3), which is itself a root DSE search over UDP: an
// ordinary LDAPMessage, one request to a datagram. (RFC 1798's
// connectionless LDAP put a name between the message ID and the
// operation; RaadMap sends the form without it and reads both.)
func ldapRootDSEDatagram() []byte {
	var attrs []byte
	for _, a := range ldapRootDSEUDPAttributes {
		attrs = append(attrs, ber(berOctetString, []byte(a))...)
	}
	return ldapSearchMessage(ldapSearchMsgID, ber(ldapFilterPres, []byte("objectClass")), attrs)
}

// kpasswdDatagram is the password-change request the TCP probe sends
// (kpasswdRequest), without the four-octet record mark of TCP: over UDP a
// request is one datagram holding the message alone (RFC 3244 s2).
func kpasswdDatagram() []byte {
	return append([]byte(nil), kpasswdRequest...)
}

// The UDP requests of a domain controller's services.
var (
	udpKerberos = Datagram{
		ID: IDUDPKerberos, Service: "kerberos", Ports: []int{udpPortKerberos},
		Spec:  "RFC 4120 s5.4.1 (AS-REQ), s5.9.1 (KRB-ERROR) and s7.2.1 (UDP: one message to a datagram, no length prefix)",
		Build: fixed(kerberosASReqMessage),
	}
	udpKpasswd = Datagram{
		ID: IDUDPKpasswd, Service: "kpasswd", Ports: []int{udpPortKpasswd},
		Spec:  "RFC 3244 s2 and s3 (request and error reply, over UDP without a record mark)",
		Build: fixed(kpasswdDatagram),
	}
	udpLDAPPing = Datagram{
		ID: IDUDPLDAPPing, Service: "ldap", Ports: []int{udpPortLDAP},
		Spec:  "[MS-ADTS] 6.3.3 (LDAP ping), 6.3.1.1 (NtVer) and 6.3.1.9 (NETLOGON_SAM_LOGON_RESPONSE_EX); RFC 4511 s4.5.1 (SearchRequest)",
		Build: fixed(ldapPingMessage),
	}
	udpLDAPRootDSE = Datagram{
		ID: IDUDPLDAPRootDSE, Service: "ldap", Ports: []int{udpPortLDAP},
		Spec:  "[MS-ADTS] 6.3.3 (a root DSE search over UDP), RFC 4511 s4.2 and s4.5.1 (LDAPMessage, SearchRequest), RFC 4512 s5.1 (root DSE)",
		Build: fixed(ldapRootDSEDatagram),
	}
)
