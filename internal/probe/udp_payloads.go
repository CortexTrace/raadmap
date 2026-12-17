package probe

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// This file writes out the bytes of each UDP request. Every function cites
// the section of the specification its layout is taken from.

// ---------------------------------------------------------------------------
// Multicast DNS, asked of one responder
// ---------------------------------------------------------------------------

// Multicast DNS constants.
const (
	dnsTypePTR = 12
	dnsClassIN = 1
	// mdnsUnicastResponse is the top bit of the class of a question, which
	// asks for the answer to be sent to the asker alone (RFC 6762 s5.4).
	mdnsUnicastResponse = 0x8000
)

// mdnsServiceEnumeration is the name whose PTR records list the service
// types a device offers (RFC 6763 s9).
var mdnsServiceEnumeration = []string{"_services", "_dns-sd", "_udp", "local"}

// mdnsServicesQuery asks one responder which service types it offers. The
// query is sent to the responder's own address and from a port that is not
// 5353, which RFC 6762 s6.7 calls a legacy unicast query: the responder
// answers the asker alone, echoing the query ID, and nothing is multicast.
func mdnsServicesQuery() []byte {
	msg := binary.BigEndian.AppendUint16(nil, DNSQueryID)
	msg = binary.BigEndian.AppendUint16(msg, 0) // standard query
	msg = binary.BigEndian.AppendUint16(msg, dnsQuestions)
	msg = append(msg, 0, 0, 0, 0, 0, 0) // ANCOUNT, NSCOUNT, ARCOUNT
	for _, label := range mdnsServiceEnumeration {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, dnsTypePTR)
	return binary.BigEndian.AppendUint16(msg, dnsClassIN|mdnsUnicastResponse)
}

// ---------------------------------------------------------------------------
// NTP
// ---------------------------------------------------------------------------

// NTP constants (RFC 5905 s7.3).
const (
	ntpPacketBytes = 48
	// ntpClientHeader is the first octet of a client request: leap
	// indicator 0, version 4, mode 3 (client).
	ntpClientHeader = 0<<6 | 4<<3 | 3
	// ntpTransmitOffset is where the transmit timestamp starts.
	ntpTransmitOffset = 40
	// ntpEraOffset is the number of seconds from the NTP epoch, 1 January
	// 1900, to the Unix epoch (RFC 5905 s6).
	ntpEraOffset = 2208988800
)

// ntpClientRequest builds the request an NTP client sends for the time: a
// header of 48 octets, all zero but for the first octet and the transmit
// timestamp, which carries the present time as a client's does.
func ntpClientRequest() []byte {
	msg := make([]byte, ntpPacketBytes)
	msg[0] = ntpClientHeader
	now := time.Now()
	binary.BigEndian.PutUint32(msg[ntpTransmitOffset:], uint32(now.Unix()+ntpEraOffset))
	binary.BigEndian.PutUint32(msg[ntpTransmitOffset+4:], uint32(now.Nanosecond()))
	return msg
}

// ---------------------------------------------------------------------------
// SNMP
// ---------------------------------------------------------------------------

// SNMP constants: the BER tags of the PDUs (RFC 3416 s3) and the values of
// the message fields (RFC 1157 s4, RFC 1901 s3, RFC 3412 s6).
const (
	snmpVersion1  = 0
	snmpVersion2c = 1
	snmpVersion3  = 3
	// snmpGetRequest is the tag of GetRequest-PDU: [0] IMPLICIT, constructed.
	snmpGetRequest = 0xA0
	berObjectID    = 0x06
	berNull        = 0x05
	// snmpCommunity is the community almost every agent ships with for
	// reading; RaadMap never tries another.
	snmpCommunity = "public"
	// snmpMaxSize is the largest message RaadMap says it accepts: the
	// largest UDP payload over IPv4.
	snmpMaxSize = 65507
	// snmpFlagReportable asks that a message the agent cannot process be
	// answered with a report, at security level noAuthNoPriv (RFC 3412 s6.4).
	snmpFlagReportable = 0x04
	// snmpSecurityUSM is the User-based Security Model (RFC 3414).
	snmpSecurityUSM = 3
)

// snmpRequestID is the request identifier RaadMap sends, the two letters
// "TM" its DNS queries carry as well, so a fingerprint can anchor on it.
var snmpRequestID = []byte{DNSQueryID >> 8, DNSQueryID & 0xFF}

// The two objects RaadMap reads, from the system group every agent
// implements (RFC 3418 s2): sysDescr.0 (1.3.6.1.2.1.1.1.0), the agent's
// description of the device, and sysObjectID.0 (1.3.6.1.2.1.1.2.0), which
// names the maker of the agent. The first two arcs share an octet (X.690
// s8.19.4): 1.3 is 0x2B.
var (
	snmpSysDescr    = []byte{0x2B, 6, 1, 2, 1, 1, 1, 0}
	snmpSysObjectID = []byte{0x2B, 6, 1, 2, 1, 1, 2, 0}
)

// snmpGetPDU builds a GetRequest-PDU for the given objects, each bound to
// NULL as a request binds it (RFC 3416 s4.2.1).
func snmpGetPDU(objects ...[]byte) []byte {
	var bindings []byte
	for _, object := range objects {
		binding := append(ber(berObjectID, object), ber(berNull, nil)...)
		bindings = append(bindings, ber(berSequence, binding)...)
	}
	pdu := ber(berInteger, snmpRequestID)
	pdu = append(pdu, ber(berInteger, []byte{0})...) // error-status
	pdu = append(pdu, ber(berInteger, []byte{0})...) // error-index
	pdu = append(pdu, ber(berSequence, bindings)...)
	return ber(snmpGetRequest, pdu)
}

// snmpCommunityGet builds a community-based message, version 1 or 2c, that
// reads the system description and object identifier with the community
// "public". It is a read; RaadMap sends no write and tries no other
// community.
func snmpCommunityGet(version byte) []byte {
	msg := ber(berInteger, []byte{version})
	msg = append(msg, ber(berOctetString, []byte(snmpCommunity))...)
	msg = append(msg, snmpGetPDU(snmpSysDescr, snmpSysObjectID)...)
	return ber(berSequence, msg)
}

// snmpV3Discovery builds the message an SNMPv3 client opens with to learn
// an agent's engine identifier: no user, no authentication, an empty engine
// ID and an empty list of objects. An agent answers with a report that
// carries its engine ID, which names its maker (RFC 3414 s4; RFC 3411 s5 for
// the layout of an engine ID).
func snmpV3Discovery() []byte {
	maxSize := binary.BigEndian.AppendUint32(nil, snmpMaxSize)[1:] // three octets: 65507 needs no fourth
	header := ber(berInteger, snmpRequestID)
	header = append(header, ber(berInteger, maxSize)...)
	header = append(header, ber(berOctetString, []byte{snmpFlagReportable})...)
	header = append(header, ber(berInteger, []byte{snmpSecurityUSM})...)

	usm := ber(berOctetString, nil)                  // msgAuthoritativeEngineID
	usm = append(usm, ber(berInteger, []byte{0})...) // msgAuthoritativeEngineBoots
	usm = append(usm, ber(berInteger, []byte{0})...) // msgAuthoritativeEngineTime
	usm = append(usm, ber(berOctetString, nil)...)   // msgUserName
	usm = append(usm, ber(berOctetString, nil)...)   // msgAuthenticationParameters
	usm = append(usm, ber(berOctetString, nil)...)   // msgPrivacyParameters
	security := ber(berOctetString, ber(berSequence, usm))

	scoped := ber(berOctetString, nil)                   // contextEngineID
	scoped = append(scoped, ber(berOctetString, nil)...) // contextName
	scoped = append(scoped, snmpGetPDU()...)

	msg := ber(berInteger, []byte{snmpVersion3})
	msg = append(msg, ber(berSequence, header)...)
	msg = append(msg, security...)
	msg = append(msg, ber(berSequence, scoped)...)
	return ber(berSequence, msg)
}

// ---------------------------------------------------------------------------
// NetBIOS name service
// ---------------------------------------------------------------------------

// NetBIOS name service constants (RFC 1002 s4.2.1 and s4.2.17).
const (
	nbnsTypeStatus = 0x0021 // NBSTAT
	nbnsNameBytes  = 16
	// nbnsEncodedLength is the length octet of an encoded name: two
	// characters for each of the sixteen octets.
	nbnsEncodedLength = 2 * nbnsNameBytes
	// nbnsWildcard is the name "*", which every node answers a status
	// request for (RFC 1002 s4.2.17).
	nbnsWildcard = '*'
	nibbleBits   = 4
	nibbleMask   = 0x0F
)

// nbnsNodeStatus builds a node status request for the wildcard name: the
// question that makes a node list the names it has registered. The name is
// sixteen octets, "*" then zeros, each octet written as two letters from A
// to P (RFC 1001 s14.1).
func nbnsNodeStatus() []byte {
	msg := binary.BigEndian.AppendUint16(nil, DNSQueryID)
	msg = binary.BigEndian.AppendUint16(msg, 0) // a query, not broadcast
	msg = binary.BigEndian.AppendUint16(msg, dnsQuestions)
	msg = append(msg, 0, 0, 0, 0, 0, 0) // ANCOUNT, NSCOUNT, ARCOUNT
	msg = append(msg, nbnsEncodedLength)
	name := [nbnsNameBytes]byte{nbnsWildcard}
	for _, octet := range name {
		msg = append(msg, 'A'+octet>>nibbleBits, 'A'+octet&nibbleMask)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, nbnsTypeStatus)
	return binary.BigEndian.AppendUint16(msg, dnsClassIN)
}

// ---------------------------------------------------------------------------
// SSDP
// ---------------------------------------------------------------------------

// ssdpSearch builds a search for the root device, sent to one device and
// not to the multicast group. A unicast search carries no MX header, and
// its HOST header names the device it is sent to (UPnP Device Architecture
// 2.0 s1.3.2). Asking for the root device alone draws one answer.
func ssdpSearch(to netip.AddrPort) []byte {
	host := net.JoinHostPort(to.Addr().String(), strconv.Itoa(int(to.Port())))
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: " + host + "\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"ST: upnp:rootdevice\r\n" +
		"USER-AGENT: " + userAgentProduct + "\r\n" +
		"\r\n")
}

// ---------------------------------------------------------------------------
// memcached over UDP
// ---------------------------------------------------------------------------

// memcachedFrameBytes is the length of the frame header that precedes every
// memcached datagram: request ID, sequence number, total number of
// datagrams and a reserved field, two octets each (memcached
// doc/protocol.txt, "UDP protocol").
const memcachedFrameBytes = 8

// memcachedUDPVersion builds the "version" command in one datagram: the
// frame header with RaadMap's request ID, sequence number 0 of 1 datagram,
// then the command as it is sent over TCP.
func memcachedUDPVersion() []byte {
	msg := binary.BigEndian.AppendUint16(make([]byte, 0, memcachedFrameBytes), DNSQueryID)
	msg = binary.BigEndian.AppendUint16(msg, 0) // sequence number
	msg = binary.BigEndian.AppendUint16(msg, 1) // datagrams in this message
	msg = binary.BigEndian.AppendUint16(msg, 0) // reserved
	return append(msg, "version\r\n"...)
}

// ---------------------------------------------------------------------------
// IKEv2
// ---------------------------------------------------------------------------

// IKEv2 constants (RFC 7296 s3.1 to s3.4 and s3.9; the numbers are from the
// IANA "Internet Key Exchange Version 2 (IKEv2) Parameters" registry the
// RFC sets up).
const (
	ikeSPIBytes        = 8
	ikeVersion2        = 0x20 // major version 2, minor version 0
	ikeExchangeSAInit  = 34
	ikeFlagInitiator   = 0x08
	ikePayloadNone     = 0
	ikePayloadSA       = 33
	ikePayloadKE       = 34
	ikePayloadNonce    = 40
	ikeHeaderBytes     = 28
	ikePayloadHeader   = 4
	ikeProposalHeader  = 8
	ikeProtocolIKE     = 1
	ikeTransformMore   = 3
	ikeTransformHeader = 8
	ikeTransformEncr   = 1
	ikeTransformPRF    = 2
	ikeTransformInteg  = 3
	ikeTransformDH     = 4
	ikeEncrAESCBC      = 12
	ikePRFSHA256       = 5
	ikeIntegSHA256     = 12
	ikeGroupMODP2048   = 14
	// ikeAttrKeyLength is the key length attribute in its short form: the
	// top bit set, then attribute type 14 (RFC 7296 s3.3.5).
	ikeAttrKeyLength = 0x800E
	ikeAESKeyBits    = 256
	// ikeKeyBytes is the length of a public value in the 2048-bit group.
	ikeKeyBytes   = 256
	ikeNonceBytes = 32
	// ikeNonESPMarker is the four zero octets that precede an IKE message
	// on port 4500, to tell it from an ESP packet (RFC 7296 s3.1).
	ikeNonESPMarker = 4
	// topBit is the highest bit of an octet.
	topBit = 0x80
)

// ikeTransform builds one transform of a proposal. last says no transform
// follows; attribute, when not empty, is appended as the transform's only
// attribute (RFC 7296 s3.3.2).
func ikeTransform(last bool, kind byte, id uint16, attribute []byte) []byte {
	more := byte(ikeTransformMore)
	if last {
		more = 0
	}
	out := []byte{more, 0}
	out = binary.BigEndian.AppendUint16(out, uint16(ikeTransformHeader+len(attribute)))
	out = append(out, kind, 0)
	out = binary.BigEndian.AppendUint16(out, id)
	return append(out, attribute...)
}

// ikePayload puts the generic payload header before a payload's body: the
// type of the payload that follows, a reserved octet and the length (RFC
// 7296 s3.2).
func ikePayload(next byte, body []byte) []byte {
	out := []byte{next, 0}
	out = binary.BigEndian.AppendUint16(out, uint16(ikePayloadHeader+len(body)))
	return append(out, body...)
}

// ikeProposal builds the one proposal RaadMap offers: AES-CBC with a
// 256-bit key, HMAC-SHA-256 for integrity and as the pseudorandom function,
// and the 2048-bit modular group. They are the algorithms RFC 8247 asks
// every implementation to support.
func ikeProposal() []byte {
	keyLength := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, ikeAttrKeyLength), ikeAESKeyBits)
	transforms := ikeTransform(false, ikeTransformEncr, ikeEncrAESCBC, keyLength)
	transforms = append(transforms, ikeTransform(false, ikeTransformPRF, ikePRFSHA256, nil)...)
	transforms = append(transforms, ikeTransform(false, ikeTransformInteg, ikeIntegSHA256, nil)...)
	transforms = append(transforms, ikeTransform(true, ikeTransformDH, ikeGroupMODP2048, nil)...)
	const transformCount = 4
	out := []byte{0, 0} // the last proposal, reserved
	out = binary.BigEndian.AppendUint16(out, uint16(ikeProposalHeader+len(transforms)))
	out = append(out, 1, ikeProtocolIKE, 0, transformCount) // proposal 1, IKE, no SPI
	return append(out, transforms...)
}

// ikeInit builds the first message of an IKEv2 exchange: the request that
// opens a negotiation, which any responder answers, with its own proposal
// or with a notification that says why not. RaadMap never sends the second
// message, so no session is ever set up and the responder drops the
// half-made one when its timer runs out. The key exchange value and the
// nonce are random, as the protocol asks; the value's top bit is cleared so
// that it is below the group's prime, as a real public value is.
//
// natTraversal puts the four zero octets before the message that port 4500
// requires.
func ikeInit(natTraversal bool) []byte {
	key := randomBytes(ikeKeyBytes)
	key[0] &^= topBit
	exchange := append([]byte{0, ikeGroupMODP2048, 0, 0}, key...)
	body := ikePayload(ikePayloadKE, ikeProposal())
	body = append(body, ikePayload(ikePayloadNonce, exchange)...)
	body = append(body, ikePayload(ikePayloadNone, randomBytes(ikeNonceBytes))...)

	msg := randomBytes(ikeSPIBytes)                 // initiator's SPI
	msg = append(msg, make([]byte, ikeSPIBytes)...) // responder's SPI: none yet
	msg = append(msg, ikePayloadSA, ikeVersion2, ikeExchangeSAInit, ikeFlagInitiator)
	msg = binary.BigEndian.AppendUint32(msg, 0) // message ID
	msg = binary.BigEndian.AppendUint32(msg, uint32(ikeHeaderBytes+len(body)))
	msg = append(msg, body...)
	if natTraversal {
		return append(make([]byte, ikeNonESPMarker), msg...)
	}
	return msg
}

// ---------------------------------------------------------------------------
// TFTP
// ---------------------------------------------------------------------------

// TFTP constants (RFC 1350 s5).
const (
	tftpOpRead = 1
	// tftpNoSuchFile is a file name no server holds, so the server answers
	// with an error packet and no transfer begins.
	tftpNoSuchFile = "raadmap-probe-no-such-file-7d1f"
	tftpModeOctet  = "octet"
)

// tftpReadRequest builds a read request for a file that cannot exist. A
// TFTP server answers it with an error packet ("file not found"), which
// shows the service is there without any file being read. The answer comes
// from a port the server picks for the transfer, not from port 69 (RFC 1350
// s4).
func tftpReadRequest() []byte {
	msg := binary.BigEndian.AppendUint16(nil, tftpOpRead)
	msg = append(msg, tftpNoSuchFile...)
	msg = append(msg, 0)
	msg = append(msg, tftpModeOctet...)
	return append(msg, 0)
}

// ---------------------------------------------------------------------------
// STUN
// ---------------------------------------------------------------------------

// STUN constants (RFC 8489 s5 and s18.1).
const (
	stunBindingRequestType = 0x0001
	stunMagicCookie        = 0x2112A442
	stunTransactionBytes   = 12
)

// stunBindingRequest builds a Binding request with no attributes: the
// question "what address do you see me at", which is what a STUN client
// asks first. The transaction ID is random, as the RFC requires.
func stunBindingRequest() []byte {
	msg := binary.BigEndian.AppendUint16(nil, stunBindingRequestType)
	msg = binary.BigEndian.AppendUint16(msg, 0) // no attributes
	msg = binary.BigEndian.AppendUint32(msg, stunMagicCookie)
	return append(msg, randomBytes(stunTransactionBytes)...)
}
