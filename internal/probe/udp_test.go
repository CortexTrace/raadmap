package probe

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// to is the address the requests of these tests are built for: one reserved
// for documentation (RFC 5737).
var to = netip.MustParseAddrPort("192.0.2.9:1900")

// build returns the bytes of the request with the given ID.
func build(t *testing.T, id string) []byte {
	t.Helper()
	d, ok := DatagramByID(id)
	if !ok {
		t.Fatalf("no UDP request %q", id)
	}
	return d.Build(to)
}

// TestEveryUDPRequestIsCatalogued checks the catalogue itself: every
// request has an ID of its own that the database may reference, names the
// specification it follows, and can be built.
func TestEveryUDPRequestIsCatalogued(t *testing.T) {
	seen := map[string]bool{}
	ids := IDs()
	for _, d := range Datagrams() {
		if seen[d.ID] {
			t.Errorf("ID %q is used twice", d.ID)
		}
		seen[d.ID] = true
		if !strings.HasPrefix(d.ID, "udp-") {
			t.Errorf("ID %q does not say it is a UDP request", d.ID)
		}
		if !slices.Contains(ids, d.ID) {
			t.Errorf("ID %q is missing from the IDs the database may reference", d.ID)
		}
		if strings.TrimSpace(d.Spec) == "" {
			t.Errorf("%s names no specification", d.ID)
		}
		if d.ID != IDUDPEmpty && (d.Service == "" || len(d.Ports) == 0) {
			t.Errorf("%s has no service or no port", d.ID)
		}
		if _, isTCP := ByID(d.ID); isTCP {
			t.Errorf("%s is also the ID of a TCP probe", d.ID)
		}
		_ = d.Build(to)
	}
}

// TestRequestsAreChosenByPort checks which requests a port is sent: its
// own, in the order written, or the datagram with nothing in it.
func TestRequestsAreChosenByPort(t *testing.T) {
	want := map[int][]string{
		53:    {IDUDPDNSVersion},
		69:    {IDUDPTFTPRead},
		123:   {IDUDPNTPClient},
		137:   {IDUDPNBNSStatus},
		161:   {IDUDPSNMPv2cGet, IDUDPSNMPv3Engine, IDUDPSNMPv1Get},
		500:   {IDUDPIKEInit},
		1900:  {IDUDPSSDPSearch},
		3478:  {IDUDPSTUNBinding},
		4500:  {IDUDPIKEInitNATT},
		5353:  {IDUDPMDNSServices},
		11211: {IDUDPMemcachedVer},
		88:    {IDUDPKerberos},
		389:   {IDUDPLDAPPing, IDUDPLDAPRootDSE},
		464:   {IDUDPKpasswd},
		// Ports with no request of their own: DHCP, which is broadcast and
		// would disturb a network, syslog, which only listens, RADIUS,
		// whose one question must be signed with a secret RaadMap does not
		// have, and a port no protocol is known for.
		67:    {IDUDPEmpty},
		514:   {IDUDPEmpty},
		1645:  {IDUDPEmpty},
		1812:  {IDUDPEmpty},
		40000: {IDUDPEmpty},
	}
	for port, ids := range want {
		var got []string
		for _, d := range DatagramsFor(port) {
			got = append(got, d.ID)
		}
		if !slices.Equal(got, ids) {
			t.Errorf("port %d is sent %v, want %v", port, got, ids)
		}
	}
	if data := EmptyDatagram().Build(to); len(data) != 0 {
		t.Errorf("the empty datagram holds %d octets", len(data))
	}
}

// TestDNSQuestionOverUDPHasNoLengthPrefix checks the DNS request against
// RFC 1035 section 4.1: the header, one question for version.bind, type
// TXT, class CH, and none of the two length octets of DNS over TCP.
func TestDNSQuestionOverUDPHasNoLengthPrefix(t *testing.T) {
	msg := build(t, IDUDPDNSVersion)
	want := "TM\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03"
	if string(msg) != want {
		t.Errorf("DNS request = %q, want %q", msg, want)
	}
	if !bytes.Equal(dnsVersionBindQuery()[2:], msg) || binary.BigEndian.Uint16(dnsVersionBindQuery()) != uint16(len(msg)) {
		t.Error("the TCP form is not the UDP message behind its length")
	}
}

// TestMDNSQuestionAsksForAUnicastAnswer checks the multicast DNS request:
// the service enumeration name of RFC 6763 section 9, type PTR, class IN
// with the unicast-response bit of RFC 6762 section 5.4.
func TestMDNSQuestionAsksForAUnicastAnswer(t *testing.T) {
	msg := build(t, IDUDPMDNSServices)
	want := "TM\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x80\x01"
	if string(msg) != want {
		t.Errorf("mDNS request = %q, want %q", msg, want)
	}
}

// TestNTPRequestIsAClientPacket checks the NTP request against RFC 5905
// section 7.3: 48 octets, version 4, mode 3, and nothing set but the
// transmit timestamp.
func TestNTPRequestIsAClientPacket(t *testing.T) {
	msg := build(t, IDUDPNTPClient)
	if len(msg) != 48 || msg[0] != 0x23 {
		t.Fatalf("NTP request: %d octets, first %#x; want 48 and 0x23 (version 4, client)", len(msg), msg[0])
	}
	if !bytes.Equal(msg[1:40], make([]byte, 39)) {
		t.Error("fields before the transmit timestamp are not zero")
	}
	if binary.BigEndian.Uint32(msg[40:]) < 3_900_000_000 {
		t.Error("the transmit timestamp is not a present-day time in the NTP era")
	}
}

// berElement reads one BER element with a short, one-octet or two-octet
// long length
// and returns its tag, its content and what follows it.
func berElement(t *testing.T, data []byte) (tag byte, content, rest []byte) {
	t.Helper()
	if len(data) < 2 {
		t.Fatalf("truncated element: %x", data)
	}
	length, header := int(data[1]), 2
	switch {
	case data[1] == 0x81 && len(data) > 2:
		length, header = int(data[2]), 3
	case data[1] == 0x82 && len(data) > 3:
		length, header = int(data[2])<<8|int(data[3]), 4
	}
	if len(data) < header+length {
		t.Fatalf("element longer than its data: %x", data)
	}
	return data[0], data[header : header+length], data[header+length:]
}

// TestSNMPCommunityRequestReadsTheSystemGroup decodes the SNMPv2c and
// SNMPv1 requests: a sequence of the version, the community "public" and a
// GetRequest for sysDescr.0 and sysObjectID.0, each bound to NULL.
func TestSNMPCommunityRequestReadsTheSystemGroup(t *testing.T) {
	for id, version := range map[string]byte{IDUDPSNMPv2cGet: 1, IDUDPSNMPv1Get: 0} {
		tag, message, rest := berElement(t, build(t, id))
		if tag != 0x30 || len(rest) != 0 {
			t.Fatalf("%s: not one sequence", id)
		}
		tag, v, message := berElement(t, message)
		if tag != 0x02 || !bytes.Equal(v, []byte{version}) {
			t.Errorf("%s: version %x", id, v)
		}
		tag, community, message := berElement(t, message)
		if tag != 0x04 || string(community) != "public" {
			t.Errorf("%s: community %q", id, community)
		}
		tag, pdu, _ := berElement(t, message)
		if tag != 0xA0 {
			t.Fatalf("%s: PDU tag %#x, want GetRequest 0xA0", id, tag)
		}
		_, requestID, pdu := berElement(t, pdu)
		_, status, pdu := berElement(t, pdu)
		_, index, pdu := berElement(t, pdu)
		if string(requestID) != "TM" || !bytes.Equal(status, []byte{0}) || !bytes.Equal(index, []byte{0}) {
			t.Errorf("%s: request ID %q, error status %x, error index %x", id, requestID, status, index)
		}
		_, bindings, _ := berElement(t, pdu)
		var objects []string
		for len(bindings) > 0 {
			var binding []byte
			_, binding, bindings = berElement(t, bindings)
			oidTag, oid, value := berElement(t, binding)
			if oidTag != 0x06 || !bytes.Equal(value, []byte{0x05, 0x00}) {
				t.Errorf("%s: a binding is not an object bound to NULL", id)
			}
			objects = append(objects, string(oid))
		}
		if !slices.Equal(objects, []string{"\x2b\x06\x01\x02\x01\x01\x01\x00", "\x2b\x06\x01\x02\x01\x01\x02\x00"}) {
			t.Errorf("%s: objects %q, want sysDescr.0 and sysObjectID.0", id, objects)
		}
	}
}

// TestSNMPv3DiscoveryCarriesNoUserAndNoEngine decodes the SNMPv3 request
// (RFC 3412 section 6, RFC 3414 section 4): version 3, the reportable flag
// alone, the user-based security model, and security parameters with an
// empty engine ID and an empty user name.
func TestSNMPv3DiscoveryCarriesNoUserAndNoEngine(t *testing.T) {
	_, message, _ := berElement(t, build(t, IDUDPSNMPv3Engine))
	_, version, message := berElement(t, message)
	_, header, message := berElement(t, message)
	_, security, message := berElement(t, message)
	if !bytes.Equal(version, []byte{3}) {
		t.Errorf("version %x", version)
	}
	_, msgID, header := berElement(t, header)
	_, maxSize, header := berElement(t, header)
	_, flags, header := berElement(t, header)
	_, model, _ := berElement(t, header)
	if string(msgID) != "TM" || !bytes.Equal(maxSize, []byte{0x00, 0xFF, 0xE3}) || !bytes.Equal(flags, []byte{0x04}) || !bytes.Equal(model, []byte{3}) {
		t.Errorf("header: ID %q, max size %x, flags %x, model %x", msgID, maxSize, flags, model)
	}
	_, usm, _ := berElement(t, security)
	_, engineID, usm := berElement(t, usm)
	_, _, usm = berElement(t, usm)
	_, _, usm = berElement(t, usm)
	_, user, _ := berElement(t, usm)
	if len(engineID) != 0 || len(user) != 0 {
		t.Errorf("engine ID %x and user %q, want both empty", engineID, user)
	}
	tag, scoped, _ := berElement(t, message)
	if tag != 0x30 || !bytes.Contains(scoped, []byte{0xA0}) {
		t.Error("the scoped PDU holds no GetRequest")
	}
}

// TestNBNSRequestAsksTheWildcardName checks the NetBIOS request against RFC
// 1002 section 4.2.17: one question for the name "*" in its encoded form,
// type NBSTAT, class IN.
func TestNBNSRequestAsksTheWildcardName(t *testing.T) {
	msg := build(t, IDUDPNBNSStatus)
	want := "TM\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CK" + strings.Repeat("A", 30) + "\x00\x00\x21\x00\x01"
	if string(msg) != want {
		t.Errorf("NetBIOS request = %q, want %q", msg, want)
	}
}

// TestSSDPSearchNamesTheDeviceItIsSentTo checks the search: a unicast
// M-SEARCH names its target in HOST and carries no MX header.
func TestSSDPSearchNamesTheDeviceItIsSentTo(t *testing.T) {
	msg := string(build(t, IDUDPSSDPSearch))
	for _, line := range []string{"M-SEARCH * HTTP/1.1\r\n", "HOST: 192.0.2.9:1900\r\n", "MAN: \"ssdp:discover\"\r\n", "ST: upnp:rootdevice\r\n"} {
		if !strings.Contains(msg, line) {
			t.Errorf("the search lacks %q:\n%s", line, msg)
		}
	}
	if strings.Contains(msg, "MX:") || !strings.HasSuffix(msg, "\r\n\r\n") {
		t.Errorf("a unicast search carries MX or does not end its headers:\n%s", msg)
	}
	v6 := ssdpSearch(netip.MustParseAddrPort("[2001:db8::1]:1900"))
	if !strings.Contains(string(v6), "HOST: [2001:db8::1]:1900\r\n") {
		t.Errorf("an IPv6 device is not named in brackets:\n%s", v6)
	}
}

// TestMemcachedRequestHasTheUDPFrame checks the eight-octet frame header of
// memcached's UDP protocol before the command.
func TestMemcachedRequestHasTheUDPFrame(t *testing.T) {
	if msg := build(t, IDUDPMemcachedVer); string(msg) != "TM\x00\x00\x00\x01\x00\x00version\r\n" {
		t.Errorf("memcached request = %q", msg)
	}
}

// TestIKERequestIsAWellFormedSAInit walks the IKEv2 request payload by
// payload (RFC 7296 section 3): the header, then SA, KE and Nonce chained
// by their next-payload octets, with lengths that add up.
func TestIKERequestIsAWellFormedSAInit(t *testing.T) {
	msg := build(t, IDUDPIKEInit)
	if len(msg) < 28 || !bytes.Equal(msg[8:16], make([]byte, 8)) || bytes.Equal(msg[:8], make([]byte, 8)) {
		t.Fatal("the initiator's SPI is zero or the responder's is not")
	}
	if msg[16] != 33 || msg[17] != 0x20 || msg[18] != 34 || msg[19] != 0x08 {
		t.Errorf("header: next payload %d, version %#x, exchange %d, flags %#x", msg[16], msg[17], msg[18], msg[19])
	}
	if int(binary.BigEndian.Uint32(msg[24:])) != len(msg) {
		t.Errorf("the header gives length %d for a message of %d", binary.BigEndian.Uint32(msg[24:]), len(msg))
	}
	next, rest := msg[16], msg[28:]
	var chain []byte
	for next != 0 {
		if len(rest) < 4 {
			t.Fatal("a payload header is cut short")
		}
		length := int(binary.BigEndian.Uint16(rest[2:]))
		if length < 4 || length > len(rest) {
			t.Fatalf("payload %d has length %d with %d octets left", next, length, len(rest))
		}
		if next == 34 && (binary.BigEndian.Uint16(rest[4:]) != 14 || length != 8+256 || rest[8]&0x80 != 0) {
			t.Error("the key exchange payload is not a 2048-bit group value below the prime")
		}
		chain = append(chain, next)
		next, rest = rest[0], rest[length:]
	}
	if !bytes.Equal(chain, []byte{33, 34, 40}) || len(rest) != 0 {
		t.Errorf("payloads %v with %d octets over, want SA, KE, Nonce and nothing more", chain, len(rest))
	}
	natt := build(t, IDUDPIKEInitNATT)
	if !bytes.Equal(natt[:4], make([]byte, 4)) || len(natt) != len(msg)+4 || natt[4+17] != 0x20 {
		t.Error("the request for port 4500 is not the same message behind four zero octets")
	}
}

// TestTFTPRequestReadsAFileThatCannotExist checks the read request of RFC
// 1350 section 5 and that its answer is expected from another port.
func TestTFTPRequestReadsAFileThatCannotExist(t *testing.T) {
	msg := build(t, IDUDPTFTPRead)
	if string(msg) != "\x00\x01"+tftpNoSuchFile+"\x00octet\x00" {
		t.Errorf("TFTP request = %q", msg)
	}
	if d, _ := DatagramByID(IDUDPTFTPRead); !d.AnyPort {
		t.Error("the TFTP answer is not accepted from another port")
	}
}

// TestSTUNRequestIsABindingRequest checks the header of RFC 8489 section
// 5: type 0x0001, no attributes, the magic cookie and a transaction ID that
// differs from one request to the next.
func TestSTUNRequestIsABindingRequest(t *testing.T) {
	msg := build(t, IDUDPSTUNBinding)
	if len(msg) != 20 || !bytes.Equal(msg[:8], []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42}) {
		t.Fatalf("STUN request = %x", msg)
	}
	if bytes.Equal(msg[8:], build(t, IDUDPSTUNBinding)[8:]) {
		t.Error("two requests carry the same transaction ID")
	}
}

// TestDomainControllerRequestsAreTheTCPMessagesWithoutFraming checks that
// the Kerberos and password-change datagrams are the messages the TCP
// probes send without the four-octet length TCP puts before them (RFC 4120
// section 7.2.1, RFC 3244 section 2), and that the Kerberos request is an
// AS-REQ ([APPLICATION 10], tag 0x6A).
func TestDomainControllerRequestsAreTheTCPMessagesWithoutFraming(t *testing.T) {
	krb := build(t, IDUDPKerberos)
	if len(krb) == 0 || krb[0] != 0x6A {
		t.Fatalf("Kerberos datagram starts %x, want an AS-REQ (0x6A)", krb[:min(len(krb), 4)])
	}
	tag, _, rest := berElement(t, krb)
	if tag != 0x6A || len(rest) != 0 {
		t.Errorf("Kerberos datagram is not one AS-REQ: tag %#x, %d octets over", tag, len(rest))
	}
	if !bytes.Equal(build(t, IDUDPKpasswd), kpasswdRequest) {
		t.Errorf("kpasswd datagram = %x, want %x", build(t, IDUDPKpasswd), kpasswdRequest)
	}
}

// ldapSearch decodes an LDAPMessage holding a SearchRequest and returns
// its base object, its scope, its filter element and its attributes.
func ldapSearch(t *testing.T, msg []byte) (base string, scope byte, filter []byte, attrs []string) {
	t.Helper()
	tag, message, rest := berElement(t, msg)
	if tag != 0x30 || len(rest) != 0 {
		t.Fatalf("not one LDAPMessage: tag %#x", tag)
	}
	_, id, message := berElement(t, message)
	if !bytes.Equal(id, []byte{1}) {
		t.Errorf("message ID %x", id)
	}
	tag, op, _ := berElement(t, message)
	if tag != 0x63 {
		t.Fatalf("operation tag %#x, want SearchRequest 0x63", tag)
	}
	_, b, op := berElement(t, op)
	_, sc, op := berElement(t, op)
	for range 4 { // derefAliases, sizeLimit, timeLimit, typesOnly
		_, _, op = berElement(t, op)
	}
	filterStart := op
	_, _, op = berElement(t, op)
	filter = filterStart[:len(filterStart)-len(op)]
	_, list, _ := berElement(t, op)
	for len(list) > 0 {
		var a []byte
		_, a, list = berElement(t, list)
		attrs = append(attrs, string(a))
	}
	return string(b), sc[0], filter, attrs
}

// TestLDAPPingAsksForNetlogonOnly checks the LDAP ping against [MS-ADTS]
// section 6.3.3: a base search of the root DSE whose filter is an AND of
// one equality test, NtVer with the value 6 in little-endian order, and
// whose one attribute is Netlogon. No domain, host or user is named.
func TestLDAPPingAsksForNetlogonOnly(t *testing.T) {
	base, scope, filter, attrs := ldapSearch(t, build(t, IDUDPLDAPPing))
	if base != "" || scope != 0 {
		t.Errorf("base %q scope %d, want the root DSE at base scope", base, scope)
	}
	want := []byte{0xA0, 0x0F, 0xA3, 0x0D, 0x04, 0x05, 'N', 't', 'V', 'e', 'r', 0x04, 0x04, 0x06, 0x00, 0x00, 0x00}
	if !bytes.Equal(filter, want) {
		t.Errorf("filter = %x, want an AND of NtVer equal to 6, %x", filter, want)
	}
	if !slices.Equal(attrs, []string{"Netlogon"}) {
		t.Errorf("attributes %q, want Netlogon alone", attrs)
	}
}

// TestLDAPRootDSEDatagramNamesItsAttributes checks the root DSE read sent
// over UDP: the same search as over TCP, but for the named identifying
// attributes, so that the answer fits one datagram.
func TestLDAPRootDSEDatagramNamesItsAttributes(t *testing.T) {
	base, scope, filter, attrs := ldapSearch(t, build(t, IDUDPLDAPRootDSE))
	if base != "" || scope != 0 || string(filter) != "\x87\x0bobjectClass" {
		t.Errorf("base %q scope %d filter %q", base, scope, filter)
	}
	if !slices.Equal(attrs, ldapRootDSEUDPAttributes) || slices.Contains(attrs, "*") {
		t.Errorf("attributes %q, want %q", attrs, ldapRootDSEUDPAttributes)
	}
}

// TestOffPortRequestsAreFewAndReadOnly checks the requests sent to a UDP
// port no request is written for: SNMPv3 discovery, then DNS and STUN, and
// none of the community reads, which carry the word "public"; a port that
// answers SNMPv3 discovery is sent the community reads next.
func TestOffPortRequestsAreFewAndReadOnly(t *testing.T) {
	var ids []string
	for _, d := range OffPortDatagrams() {
		ids = append(ids, d.ID)
		if bytes.Contains(d.Build(to), []byte("public")) {
			t.Errorf("%s carries a community", d.ID)
		}
	}
	if want := []string{IDUDPSNMPv3Engine, IDUDPDNSVersion, IDUDPSTUNBinding}; !slices.Equal(ids, want) {
		t.Errorf("off-port requests %v, want %v", ids, want)
	}
	v3, _ := DatagramByID(IDUDPSNMPv3Engine)
	var next []string
	for _, d := range Companions(v3) {
		next = append(next, d.ID)
	}
	if want := []string{IDUDPSNMPv2cGet, IDUDPSNMPv1Get}; !slices.Equal(next, want) {
		t.Errorf("after SNMPv3 discovery %v is sent, want %v", next, want)
	}
	if len(Companions(EmptyDatagram())) != 0 {
		t.Error("the empty datagram has companions")
	}
	if OwnRequests(16100) || !OwnRequests(161) {
		t.Error("OwnRequests is wrong for 16100 or 161")
	}
}
