package fields

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

// tlv encodes one BER element with a definite length, for the tests.
func tlv(tag byte, content []byte) []byte {
	n := len(content)
	switch {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, content...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, content...)
	default:
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, content...)
	}
}

// utf16le encodes s as little-endian UTF-16.
func utf16le(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// challenge builds an NTLM CHALLENGE_MESSAGE naming a computer and a
// domain, with a version.
func challenge() []byte {
	var info []byte
	for _, p := range []struct {
		id    uint16
		value string
	}{{2, "LAB"}, {1, "DC01"}, {4, "lab.example"}, {3, "dc01.lab.example"}, {5, "lab.example"}} {
		v := utf16le(p.value)
		info = binary.LittleEndian.AppendUint16(info, p.id)
		info = binary.LittleEndian.AppendUint16(info, uint16(len(v)))
		info = append(info, v...)
	}
	info = append(info, 0, 0, 0, 0)
	msg := []byte("NTLMSSP\x00")
	msg = binary.LittleEndian.AppendUint32(msg, 2)
	msg = append(msg, make([]byte, 8)...) // TargetNameFields
	msg = binary.LittleEndian.AppendUint32(msg, ntlmFlagVersion|ntlmFlagTargetInfo)
	msg = append(msg, make([]byte, 16)...) // challenge, reserved
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(info)))
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(info)))
	msg = binary.LittleEndian.AppendUint32(msg, ntlmFixedBytes+ntlmVersionBytes)
	msg = append(msg, 10, 0, 0x7C, 0x4F, 0, 0, 0, 0x0F) // 10.0.20348
	return append(msg, info...)
}

// wantLines fails unless every line of want is among the decoded lines.
func wantLines(t *testing.T, name string, got string, ok bool, want ...string) {
	t.Helper()
	if !ok {
		t.Fatalf("%s: nothing decoded", name)
	}
	lines := strings.Split(got, "\n")
	for _, w := range want {
		found := false
		for _, l := range lines {
			if l == w {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no line %q in\n%s", name, w, got)
		}
	}
}

func TestNTLMChallengeInSMBAndWinRM(t *testing.T) {
	wrapped := append([]byte("\x00\x00\x01\x00\xFESMB some header bytes"), challenge()...)
	got, ok := Decode(ProbeSMBNTLM, wrapped)
	wantLines(t, "smb", got, ok, "ntlm=challenge", "ntlm_netbios_computer=DC01", "ntlm_netbios_domain=LAB",
		"ntlm_dns_computer=dc01.lab.example", "ntlm_dns_domain=lab.example", "ntlm_os_version=10.0.20348", "windows=Windows Server 2022")
	http := "HTTP/1.1 401 \r\nServer: Microsoft-HTTPAPI/2.0\r\nWWW-Authenticate: Negotiate " +
		base64.StdEncoding.EncodeToString(challenge()) + "\r\n\r\n"
	got, ok = Decode(ProbeWSManNTLM, []byte(http))
	wantLines(t, "wsman", got, ok, "http_status=401", "http_server=Microsoft-HTTPAPI/2.0", "http_auth_scheme=Negotiate", "ntlm_dns_tree=lab.example")
	if _, ok := Decode(ProbeSMBNTLM, []byte("no challenge here")); ok {
		t.Error("an answer without a challenge decodes to nothing")
	}
}

func TestRDP(t *testing.T) {
	confirm := []byte{0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0, 0, 0x12, 0x34, 0x00, 0x02, 0x1F, 0x08, 0x00, 0x02, 0, 0, 0}
	got, ok := Decode(ProbeRDPNegotiate, append(confirm, tlv(0x30, challenge())...))
	wantLines(t, "rdp", got, ok, "rdp=x224-confirm", "rdp_protocol=hybrid", "rdp_restricted_admin=supported", "windows=Windows Server 2022")
	failure := []byte{0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0, 0, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00, 0x05, 0, 0, 0}
	got, ok = Decode(ProbeRDPNegotiate, failure)
	wantLines(t, "rdp failure", got, ok, "rdp_failure=hybrid_required_by_server")
}

func TestKerberosError(t *testing.T) {
	field := func(n byte, inner []byte) []byte { return tlv(0xA0+n, inner) }
	seq := field(0, tlv(0x02, []byte{5}))
	seq = append(seq, field(1, tlv(0x02, []byte{30}))...)
	seq = append(seq, field(4, tlv(0x18, []byte("20261217120000Z")))...)
	seq = append(seq, field(5, tlv(0x02, []byte{0}))...)
	seq = append(seq, field(6, tlv(0x02, []byte{6}))...)
	seq = append(seq, field(9, tlv(0x1B, []byte("LAB.EXAMPLE")))...)
	msg := tlv(0x7E, tlv(0x30, seq))
	framed := binary.BigEndian.AppendUint32(nil, uint32(len(msg)))
	got, ok := Decode(ProbeKerberos, append(framed, msg...))
	wantLines(t, "kerberos", got, ok, "kerberos=krb-error", "kerberos_version=5", "kerberos_server_time=20261217120000Z",
		"kerberos_error=6", "kerberos_error_name=KDC_ERR_C_PRINCIPAL_UNKNOWN", "kerberos_realm=LAB.EXAMPLE")
}

func TestEPMBindAck(t *testing.T) {
	body := []byte{0xB8, 0x10, 0xB8, 0x10, 0x01, 0x02, 0x03, 0x04, 0x04, 0x00, '1', '3', '5', 0x00}
	body = append(body, 0, 0)       // pad to four octets
	body = append(body, 1, 0, 0, 0) // n_results, reserved
	body = append(body, 0, 0, 0, 0) // result acceptance, reason
	body = append(body, make([]byte, 20)...)
	hdr := []byte{5, 0, 12, 3, 0x10, 0, 0, 0}
	hdr = binary.LittleEndian.AppendUint16(hdr, uint16(16+len(body)))
	hdr = append(hdr, 0, 0, 1, 0, 0, 0)
	got, ok := Decode(ProbeEPM, append(hdr, body...))
	wantLines(t, "epm", got, ok, "msrpc=bind_ack", "msrpc_max_xmit=4280", "msrpc_secondary_address=135", "msrpc_result=acceptance")
}

func TestRootDSE(t *testing.T) {
	attr := func(name string, values ...string) []byte {
		var set []byte
		for _, v := range values {
			set = append(set, tlv(0x04, []byte(v))...)
		}
		return tlv(0x30, append(tlv(0x04, []byte(name)), tlv(0x31, set)...))
	}
	var attrs []byte
	attrs = append(attrs, attr("defaultNamingContext", "DC=lab,DC=example")...)
	attrs = append(attrs, attr("dnsHostName", "dc01.lab.example")...)
	attrs = append(attrs, attr("domainFunctionality", "7")...)
	attrs = append(attrs, attr("supportedCapabilities", "1.2.840.113556.1.4.800")...)
	attrs = append(attrs, attr("currentTime", "ignored")...)
	entry := tlv(0x64, append(tlv(0x04, nil), tlv(0x30, attrs)...))
	msg := tlv(0x30, append(tlv(0x02, []byte{1}), entry...))
	done := tlv(0x30, append(tlv(0x02, []byte{1}), tlv(0x65, []byte{0x0A, 1, 0, 4, 0, 4, 0})...))
	got, ok := Decode(ProbeLDAPRootDSE, append(msg, done...))
	wantLines(t, "rootdse", got, ok, "ldap=rootdse", "ldap_defaultnamingcontext=DC=lab,DC=example",
		"ldap_dnshostname=dc01.lab.example", "ad_domain_level=Windows Server 2016", "active_directory=yes")
	if strings.Contains(got, "currenttime") {
		t.Error("an attribute outside the list is not reported")
	}
}

func TestMSSQLPrelogin(t *testing.T) {
	table := []byte{0x00, 0x00, 0x0B, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x01, 0xFF}
	data := []byte{15, 0, 0x07, 0xD0, 0, 0, 0x02}
	body := append(table, data...)
	hdr := []byte{0x04, 0x01}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(8+len(body)))
	hdr = append(hdr, 0, 0, 1, 0)
	got, ok := Decode(ProbeMSSQLPrelogin, append(hdr, body...))
	wantLines(t, "mssql", got, ok, "mssql=prelogin", "mssql_version=15.0.2000", "mssql_release=SQL Server 2019", "mssql_encryption=not_supported")
}

func TestOracleRefuse(t *testing.T) {
	text := "(DESCRIPTION=(TMP=)(VSNNUM=352321536)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))"
	pkt := binary.BigEndian.AppendUint16(nil, uint16(12+len(text)))
	pkt = append(pkt, 0, 0, 4, 0, 0, 0, 0x22, 0)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(text)))
	got, ok := Decode(ProbeOracleTNS, append(pkt, text...))
	wantLines(t, "oracle", got, ok, "tns=refuse", "tns_version=21.0.0.0.0", "tns_error=12514")
}

func TestJDWPAndRMI(t *testing.T) {
	str := func(s string) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...) }
	reply := str("Java Debug Wire Protocol (Reference Implementation) version 17.0\nJVM Debug Interface version 17.0")
	reply = binary.BigEndian.AppendUint32(reply, 17)
	reply = binary.BigEndian.AppendUint32(reply, 0)
	reply = append(reply, str("17.0.13")...)
	reply = append(reply, str("OpenJDK 64-Bit Server VM")...)
	hdr := binary.BigEndian.AppendUint32(nil, uint32(11+len(reply)))
	hdr = append(hdr, 0, 0, 0, 1, 0x80, 0, 0)
	got, ok := Decode(ProbeJDWP, append(append([]byte("JDWP-Handshake"), hdr...), reply...))
	wantLines(t, "jdwp", got, ok, "jdwp=handshake", "jdwp_version=17.0", "jvm_version=17.0.13", "jvm_name=OpenJDK 64-Bit Server VM")
	ack := append([]byte{0x4E, 0x00, 0x09}, "10.0.0.20"...)
	ack = append(ack, 0, 0, 0xC3, 0x50)
	got, ok = Decode(ProbeJavaRMI, ack)
	wantLines(t, "rmi", got, ok, "rmi=protocol-ack", "rmi_client_seen_as=10.0.0.20")
}

func TestRPCBindDump(t *testing.T) {
	r := []byte{0x80, 0, 0, 0}
	for _, v := range []uint32{0x1234, 1, 0, 0, 0, 0} {
		r = binary.BigEndian.AppendUint32(r, v)
	}
	for _, m := range [][4]uint32{{100000, 2, 6, 111}, {100003, 3, 6, 2049}} {
		r = binary.BigEndian.AppendUint32(r, 1)
		for _, v := range m {
			r = binary.BigEndian.AppendUint32(r, v)
		}
	}
	r = binary.BigEndian.AppendUint32(r, 0)
	got, ok := Decode(ProbeRPCBind, r)
	wantLines(t, "rpcbind", got, ok, "rpc=portmap", "rpc_program=rpcbind v2 tcp 111", "rpc_program=nfs v3 tcp 2049")
}

func TestModbusCassandraIPMIOpenVPN(t *testing.T) {
	modbus := []byte{0, 1, 0, 0, 0, 0x1A, 0, 0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x02,
		0x00, 0x07, 'S', 'i', 'e', 'm', 'e', 'n', 's', 0x01, 0x07, 'S', 'I', 'M', 'A', 'T', 'I', 'C'}
	got, ok := Decode(ProbeModbus, modbus)
	wantLines(t, "modbus", got, ok, "modbus=device-id", "modbus_vendor=Siemens", "modbus_product_code=SIMATIC")

	var body []byte
	body = binary.BigEndian.AppendUint16(body, 1)
	body = append(body, 0, 11)
	body = append(body, "CQL_VERSION"...)
	body = append(body, 0, 1, 0, 5)
	body = append(body, "3.4.7"...)
	frame := []byte{0x84, 0, 0, 0, 0x06}
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(body)))
	got, ok = Decode(ProbeCassandra, append(frame, body...))
	wantLines(t, "cassandra", got, ok, "cql=supported", "cql_cql_version=3.4.7")

	ipmi := []byte{0x06, 0x00, 0xFF, 0x07, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
		0x81, 0x1C, 0x63, 0x20, 0x00, 0x38, 0x00, 0x01, 0x97, 0x04, 0x03, 0, 0, 0, 0}
	got, ok = Decode(ProbeUDPIPMI, ipmi)
	wantLines(t, "ipmi", got, ok, "ipmi=auth-caps", "ipmi_version=2.0", "ipmi_null_user=enabled")

	got, ok = Decode(ProbeUDPOpenVPN, []byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 0})
	wantLines(t, "openvpn", got, ok, "openvpn=hard-reset-server")
}

// TestDecodeSMB1 reads an SMB1 NEGOTIATE answer as a decoy recorded in the
// lab sent it: no extended security, so the domain and computer name follow
// an empty challenge, in UTF-16.
func TestDecodeSMB1(t *testing.T) {
	words := []byte{
		0x00, 0x00, // DialectIndex
		0x03,                   // SecurityMode: user level, encrypted passwords
		0x01, 0x00, 0x01, 0x00, // MaxMpxCount, MaxNumberVcs
		0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // MaxBufferSize, MaxRawSize
		0x00, 0x00, 0x00, 0x00, // SessionKey
		0xfd, 0xe3, 0x00, 0x00, // Capabilities: unicode, no extended security
		0, 0, 0, 0, 0, 0, 0, 0, // SystemTime
		0xc4, 0xff, // ServerTimeZone
		0x00, // ChallengeLength
	}
	names := append(utf16z("WORKGROUP"), utf16z("HOMEUSER-3AF6FE")...)
	// Command NEGOTIATE (0x72), status 0, then Flags with the reply bit
	// (0x80) that every server answer carries, and the rest of the header.
	msg := append([]byte{0xFF, 'S', 'M', 'B', 0x72, 0, 0, 0, 0, 0x80}, make([]byte, 22)...)
	msg = append(msg, 17)
	msg = append(msg, words...)
	msg = append(msg, byte(len(names)), 0)
	msg = append(msg, names...)
	data := append([]byte{0, 0, 0, byte(len(msg))}, msg...)
	got, ok := Decode(ProbeSMB1Negotiate, data)
	want := "smb1=negotiate\nsmb1_signing=not_required\nsmb1_domain=WORKGROUP\nsmb1_server=HOMEUSER-3AF6FE"
	if !ok || got != want {
		t.Fatalf("Decode = %q, %v; want %q", got, ok, want)
	}
}

// utf16z writes s in little-endian UTF-16 with a terminating zero.
func utf16z(s string) []byte {
	var out []byte
	for _, r := range s {
		out = append(out, byte(r), 0)
	}
	return append(out, 0, 0)
}

// TestDecodeMemcachedStats decodes the opening of memcached 1.6.46's
// answer to "stats" (db/observations/memcached-1.6-alpine.yaml): the
// version, the libevent release, the pointer size and the memory limit
// are kept, and the process number, the times and the counters are not.
func TestDecodeMemcachedStats(t *testing.T) {
	answer := "STAT pid 1\r\nSTAT uptime 126\r\nSTAT time 1797501793\r\nSTAT version 1.6.46\r\n" +
		"STAT libevent 2.1.13-stable\r\nSTAT pointer_size 64\r\nSTAT curr_connections 2\r\n" +
		"STAT limit_maxbytes 67108864\r\nSTAT version 9.9.9\r\nEND\r\n"
	got, ok := Decode(ProbeMemcachedStats, []byte(answer))
	want := "memcached=stats\nmemcached_version=1.6.46\nmemcached_libevent=2.1.13-stable\nmemcached_pointer_size=64\nmemcached_limit_maxbytes=67108864"
	if !ok || got != want {
		t.Errorf("Decode = %q, %v; want %q", got, ok, want)
	}
	for _, other := range []string{"ERROR\r\n", "VERSION 1.6.46\r\n", "END\r\n"} {
		if got, ok := Decode(ProbeMemcachedStats, []byte(other)); ok {
			t.Errorf("Decode(%q) = %q, want nothing", other, got)
		}
	}
}

// TestDomainControllerAnswersOverUDP decodes the UDP forms of the
// Kerberos, password-change and root DSE answers: the same messages as
// over TCP with no length before them, and a root DSE entry in the
// connectionless form of RFC 1798, which carries a name after the message
// ID.
func TestDomainControllerAnswersOverUDP(t *testing.T) {
	field := func(n byte, inner []byte) []byte { return tlv(0xA0+n, inner) }
	seq := field(0, tlv(0x02, []byte{5}))
	seq = append(seq, field(6, tlv(0x02, []byte{6}))...)
	seq = append(seq, field(9, tlv(0x1B, []byte("LAB.EXAMPLE")))...)
	krbErr := tlv(0x7E, tlv(0x30, seq))
	got, ok := Decode(ProbeUDPKerberos, krbErr)
	wantLines(t, "kerberos over UDP", got, ok, "kerberos=krb-error", "kerberos_error=6", "kerberos_realm=LAB.EXAMPLE")

	reply := binary.BigEndian.AppendUint16(nil, uint16(6+len(krbErr)))
	reply = append(reply, 0x00, 0x01, 0x00, 0x00) // version 1, no AP-REP
	got, ok = Decode(ProbeUDPKpasswd, append(reply, krbErr...))
	wantLines(t, "kpasswd over UDP", got, ok, "kpasswd_version=0x0001", "kerberos=krb-error", "kerberos_realm=LAB.EXAMPLE")

	attrs := tlv(0x30, append(tlv(0x04, []byte("vendorName")), tlv(0x31, tlv(0x04, []byte("Samba Team (https://www.samba.org)")))...))
	entry := tlv(0x64, append(tlv(0x04, nil), tlv(0x30, attrs)...))
	cldap := tlv(0x30, append(append(tlv(0x02, []byte{1}), tlv(0x04, nil)...), entry...))
	got, ok = Decode(ProbeUDPLDAPRootDSE, cldap)
	wantLines(t, "root DSE over UDP", got, ok, "ldap=rootdse", "ldap_vendorname=Samba Team (https://www.samba.org)")
}

// netlogonEx builds a NETLOGON_SAM_LOGON_RESPONSE_EX ([MS-ADTS] 6.3.1.9)
// with names compressed as a domain controller writes them: the domain
// written once and every later name that ends in it pointing back to it.
func netlogonEx() []byte {
	v := binary.LittleEndian.AppendUint16(nil, 23) // LOGON_SAM_LOGON_RESPONSE_EX
	v = append(v, 0, 0)
	v = binary.LittleEndian.AppendUint32(v, 0x000013fd)
	v = append(v, 0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 1, 2, 3, 4, 5, 6, 7, 8)
	domain := len(v)
	v = append(v, 3, 'l', 'a', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0) // forest
	v = append(v, 0xC0, byte(domain))                                        // domain: the same name
	v = append(v, 4, 'd', 'c', '0', '1', 0xC0, byte(domain))                 // host
	v = append(v, 3, 'L', 'A', 'B', 0)                                       // NetBIOS domain
	v = append(v, 4, 'D', 'C', '0', '1', 0)                                  // NetBIOS computer
	v = append(v, 0)                                                         // user
	site := len(v)
	v = append(v, 9, 'L', 'a', 'b', '-', 'S', 'i', 't', 'e', '1', 0) // DC site
	v = append(v, 0xC0, byte(site))                                  // client site
	v = binary.LittleEndian.AppendUint32(v, 5)
	return append(v, 0xFF, 0xFF, 0xFF, 0xFF)
}

// pingAnswer wraps a Netlogon value in the search result entry a domain
// controller answers an LDAP ping with.
func pingAnswer(value []byte) []byte {
	attr := tlv(0x30, append(tlv(0x04, []byte("netlogon")), tlv(0x31, tlv(0x04, value))...))
	entry := tlv(0x64, append(tlv(0x04, nil), tlv(0x30, attr)...))
	return tlv(0x30, append(tlv(0x02, []byte{1}), entry...))
}

// TestLDAPPingAnswer decodes a domain controller's answer to an LDAP ping:
// the operation code, the roles its flags give, the domain's GUID and the
// compressed names ([MS-ADTS] 6.3.1.2, 6.3.1.9 and 6.3.7).
func TestLDAPPingAnswer(t *testing.T) {
	got, ok := Decode(ProbeUDPLDAPPing, pingAnswer(netlogonEx()))
	wantLines(t, "ldap ping", got, ok, "ldap=netlogon", "netlogon_opcode=LOGON_SAM_LOGON_RESPONSE_EX",
		"ad_dc_flags=0x000013fd", "ad_dc_roles=PDC,GC,LDAP,DS,KDC,TIMESERV,CLOSEST,WRITABLE,GOOD_TIMESERV,FULL_SECRET_DOMAIN_6",
		"active_directory=yes", "ad_domain_guid=12345678-9abc-def0-0102-030405060708",
		"ad_forest=lab.example", "ad_domain=lab.example", "ad_dc_name=dc01.lab.example",
		"ad_netbios_domain=LAB", "ad_netbios_computer=DC01", "ad_dc_site=Lab-Site1", "ad_client_site=Lab-Site1")
}

// TestLDAPPingAnswerIsReadSafely feeds the decoder answers a hostile or
// broken server could send: names that point at themselves, names cut
// short, and a structure too short for its fixed part. Each is read as far
// as it goes, and none hangs.
func TestLDAPPingAnswerIsReadSafely(t *testing.T) {
	loop := netlogonEx()[:24]
	loop = append(loop, 0xC0, 24) // a pointer to itself
	got, ok := Decode(ProbeUDPLDAPPing, pingAnswer(loop))
	wantLines(t, "pointer loop", got, ok, "netlogon_opcode=LOGON_SAM_LOGON_RESPONSE_EX")
	if strings.Contains(got, "ad_forest=") {
		t.Errorf("a name that points at itself was read:\n%s", got)
	}
	cut := netlogonEx()[:30]
	if got, ok := Decode(ProbeUDPLDAPPing, pingAnswer(cut)); !ok || strings.Contains(got, "ad_forest=") {
		t.Errorf("a name cut short was read: %q", got)
	}
	short := []byte{23, 0, 0, 0}
	got, ok = Decode(ProbeUDPLDAPPing, pingAnswer(short))
	wantLines(t, "short structure", got, ok, "netlogon_opcode=LOGON_SAM_LOGON_RESPONSE_EX")
	if _, ok := Decode(ProbeUDPLDAPPing, []byte("not an LDAP message")); ok {
		t.Error("an answer that is not LDAP decodes to something")
	}
}
