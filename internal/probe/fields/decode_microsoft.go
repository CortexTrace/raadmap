package fields

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Remote Desktop: X.224 Connection Confirm ([MS-RDPBCGR] 2.2.1.2)
// ---------------------------------------------------------------------------

// RDP negotiation constants ([MS-RDPBCGR] 2.2.1.2.1 and 2.2.1.2.2).
const (
	tpktVersion       = 0x03
	tpktHeaderBytes   = 4
	x224ConfirmCode   = 0xD0
	x224FixedBytes    = 7
	rdpNegResponse    = 0x02
	rdpNegFailure     = 0x03
	rdpNegBlockBytes  = 8
	rdpFlagDynVCGFX   = 0x02
	rdpFlagRestricted = 0x08
)

// rdpProtocols names the security protocols of selectedProtocol.
var rdpProtocols = map[uint32]string{
	0x00: "rdp", 0x01: "ssl", 0x02: "hybrid", 0x04: "rdstls", 0x08: "hybrid_ex", 0x10: "rdsaad",
}

// rdpFailures names the failure codes of an RDP_NEG_FAILURE.
var rdpFailures = map[uint32]string{
	1: "ssl_required_by_server", 2: "ssl_not_allowed_by_server", 3: "ssl_cert_not_on_server",
	4: "inconsistent_flags", 5: "hybrid_required_by_server", 6: "ssl_with_user_auth_required_by_server",
}

// decodeRDP reads the answer to the RDP negotiation: the X.224 Connection
// Confirm with the security protocol the server selected or the reason it
// refused, and, when the probe went on into CredSSP, the NTLM challenge.
func decodeRDP(data []byte) []string {
	if len(data) < tpktHeaderBytes+x224FixedBytes || data[0] != tpktVersion {
		return nil
	}
	size := int(binary.BigEndian.Uint16(data[2:4]))
	if size > len(data) || size < tpktHeaderBytes+x224FixedBytes || data[5] != x224ConfirmCode {
		return nil
	}
	out := []string{"rdp=x224-confirm"}
	neg := data[tpktHeaderBytes+x224FixedBytes : size]
	if len(neg) >= rdpNegBlockBytes {
		value := binary.LittleEndian.Uint32(neg[4:8])
		switch neg[0] {
		case rdpNegResponse:
			out = append(out, "rdp_protocol="+nameOr(rdpProtocols, value))
			if neg[1]&rdpFlagRestricted != 0 {
				out = append(out, "rdp_restricted_admin=supported")
			}
			if neg[1]&rdpFlagDynVCGFX != 0 {
				out = append(out, "rdp_graphics_pipeline=supported")
			}
		case rdpNegFailure:
			out = append(out, "rdp_failure="+nameOr(rdpFailures, value))
		}
	} else {
		out = append(out, "rdp_protocol=rdp-legacy")
	}
	if info, ok := NTLMChallenge(data[size:]); ok {
		out = append(out, info.lines()...)
	}
	return out
}

// nameOr returns the name of value in names, or its number.
func nameOr(names map[uint32]string, value uint32) string {
	if n, ok := names[value]; ok {
		return n
	}
	return fmt.Sprintf("0x%x", value)
}

// ---------------------------------------------------------------------------
// Kerberos: KRB-ERROR (RFC 4120 s5.9.1)
// ---------------------------------------------------------------------------

// Kerberos message tags (RFC 4120 s5.10).
const (
	krbASRep       = 0x6B
	krbError       = 0x7E
	krbTCPLenBytes = 4
)

// krbErrorNames names the error codes a KDC answers an AS-REQ with most
// often (RFC 4120 s7.5.9).
var krbErrorNames = map[int]string{
	6: "KDC_ERR_C_PRINCIPAL_UNKNOWN", 7: "KDC_ERR_S_PRINCIPAL_UNKNOWN", 14: "KDC_ERR_ETYPE_NOSUPP",
	18: "KDC_ERR_CLIENT_REVOKED", 24: "KDC_ERR_PREAUTH_FAILED", 25: "KDC_ERR_PREAUTH_REQUIRED",
	37: "KRB_AP_ERR_SKEW", 60: "KRB_ERR_GENERIC", 68: "KDC_ERR_WRONG_REALM",
}

// decodeKerberos reads a KDC's answer to an AS-REQ over TCP: the error it
// returns, with its realm and its clock.
func decodeKerberos(data []byte) []string {
	if len(data) > krbTCPLenBytes && data[0] != krbError && data[0] != krbASRep {
		data = data[krbTCPLenBytes:]
	}
	return krbErrorLines(data)
}

// krbErrorLines reads a KRB-ERROR at the start of data.
func krbErrorLines(data []byte) []string {
	tag, body, _, ok := berRead(data)
	if !ok {
		return nil
	}
	if tag == krbASRep {
		return []string{"kerberos=as-rep"}
	}
	if tag != krbError {
		return nil
	}
	_, seq, _, ok := berRead(body)
	if !ok {
		return nil
	}
	out := []string{"kerberos=krb-error"}
	for len(seq) > 0 {
		var field []byte
		var t byte
		if t, field, seq, ok = berRead(seq); !ok {
			break
		}
		_, value, _, ok := berRead(field)
		if !ok {
			continue
		}
		switch t {
		case 0xA0:
			out = append(out, "kerberos_version="+strconv.Itoa(berInt(value)))
		case 0xA4:
			out = append(out, "kerberos_server_time="+string(value))
		case 0xA6:
			code := berInt(value)
			out = append(out, "kerberos_error="+strconv.Itoa(code))
			if name, ok := krbErrorNames[code]; ok {
				out = append(out, "kerberos_error_name="+name)
			}
		case 0xA9:
			out = append(out, "kerberos_realm="+string(value))
		case 0xAB:
			out = append(out, "kerberos_text="+string(value))
		}
	}
	return out
}

// berInt reads a BER integer of up to four octets.
func berInt(b []byte) int {
	if len(b) == 0 || len(b) > 4 {
		return -1
	}
	n := int32(int8(b[0]))
	for _, c := range b[1:] {
		n = n<<8 | int32(c)
	}
	return int(n)
}

// kpasswd reply framing (RFC 3244 s2 and s3).
const kpasswdHeaderBytes = 6

// decodeKpasswd reads a password-change server's answer over TCP: a record
// mark, then the reply.
func decodeKpasswd(data []byte) []string {
	if len(data) > krbTCPLenBytes {
		data = data[krbTCPLenBytes:]
	}
	return kpasswdLines(data)
}

// decodeKpasswdDatagram reads a password-change server's answer over UDP,
// which is the reply alone in one datagram (RFC 3244 s2).
func decodeKpasswdDatagram(data []byte) []string {
	return kpasswdLines(data)
}

// kpasswdLines reads a password-change reply: the reply header and, for a
// request the server cannot use, a KRB-ERROR; or a KRB-ERROR sent alone.
func kpasswdLines(data []byte) []string {
	if len(data) >= kpasswdHeaderBytes && data[0] != krbError {
		version := binary.BigEndian.Uint16(data[2:4])
		out := []string{fmt.Sprintf("kpasswd_version=0x%04x", version)}
		if i := indexByte(data, krbError); i >= 0 {
			out = append(out, krbErrorLines(data[i:])...)
		}
		return out
	}
	return krbErrorLines(data)
}

// indexByte returns the index of the first c in b, or -1.
func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// MS-RPCE endpoint mapper: bind_ack (C706 s12.6.4.4)
// ---------------------------------------------------------------------------

// Connection-oriented DCE/RPC header (C706 s12.6.3.1).
const (
	rpcVersion       = 5
	rpcBindAck       = 12
	rpcBindNak       = 13
	rpcHeaderBytes   = 16
	rpcBindAckFixed  = 8
	rpcResultBytes   = 24
	rpcMaxSecondAddr = 64
)

// decodeEPM reads the endpoint mapper's answer to a bind: whether it
// accepted the interface, its fragment sizes and the secondary address it
// names for the association.
func decodeEPM(data []byte) []string {
	if len(data) < rpcHeaderBytes || data[0] != rpcVersion {
		return nil
	}
	switch data[2] {
	case rpcBindNak:
		return []string{"msrpc=bind_nak"}
	case rpcBindAck:
	default:
		return nil
	}
	body := data[rpcHeaderBytes:]
	if len(body) < rpcBindAckFixed+2 {
		return []string{"msrpc=bind_ack"}
	}
	out := []string{
		"msrpc=bind_ack",
		"msrpc_max_xmit=" + strconv.Itoa(int(binary.LittleEndian.Uint16(body[0:2]))),
		"msrpc_max_recv=" + strconv.Itoa(int(binary.LittleEndian.Uint16(body[2:4]))),
	}
	n := int(binary.LittleEndian.Uint16(body[8:10]))
	addr := body[10:]
	if n > 0 && n <= len(addr) && n <= rpcMaxSecondAddr {
		out = append(out, "msrpc_secondary_address="+strings.TrimRight(string(addr[:n]), "\x00"))
		// The results follow the address, aligned to four octets.
		rest := 10 + n
		rest += (4 - rest%4) % 4
		if rest+4+rpcResultBytes <= len(body) && body[rest] > 0 {
			result := binary.LittleEndian.Uint16(body[rest+4 : rest+6])
			out = append(out, "msrpc_result="+map[uint16]string{0: "acceptance", 1: "user_rejection", 2: "provider_rejection"}[result])
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// LDAP root DSE (RFC 4511 s4.5.2, RFC 4512 s5.1, [MS-ADTS] 3.1.1.3.2)
// ---------------------------------------------------------------------------

// LDAP message tags (RFC 4511 s4.2 and s4.5).
const (
	ldapSearchResultEntry = 0x64
	berSet                = 0x31
	ldapMaxValues         = 64
)

// rootDSEAttributes are the root DSE attributes the decoder reports, by
// their lower-case names.
var rootDSEAttributes = map[string]bool{
	"defaultnamingcontext": true, "rootdomainnamingcontext": true, "dnshostname": true,
	"servername": true, "domainfunctionality": true, "forestfunctionality": true,
	"domaincontrollerfunctionality": true, "supportedldapversion": true, "vendorname": true,
	"vendorversion": true, "isglobalcatalogready": true, "ldapservicename": true,
	"namingcontexts": true, "supportedsaslmechanisms": true, "supportedcapabilities": true,
	"configcontext": true, "structuralobjectclass": true, "objectclass": true,
}

// adFunctionalLevels names the functional levels of an Active Directory
// domain, forest or domain controller ([MS-ADTS] 6.1.4.4).
var adFunctionalLevels = map[string]string{
	"0": "Windows 2000", "1": "Windows Server 2003 interim", "2": "Windows Server 2003",
	"3": "Windows Server 2008", "4": "Windows Server 2008 R2", "5": "Windows Server 2012",
	"6": "Windows Server 2012 R2", "7": "Windows Server 2016", "10": "Windows Server 2025",
}

// ldapActiveDirectory is the capability an Active Directory domain
// controller lists in supportedCapabilities ([MS-ADTS] 3.1.1.3.4.3.1,
// LDAP_CAP_ACTIVE_DIRECTORY_OID).
const ldapActiveDirectory = "1.2.840.113556.1.4.800"

// decodeRootDSE reads the attributes of a root DSE search result entry,
// over TCP or in a datagram.
func decodeRootDSE(data []byte) []string {
	var out []string
	for _, op := range ldapOperations(data) {
		if op.tag == ldapSearchResultEntry {
			out = append(out, rootDSEEntry(op.content)...)
		}
	}
	return out
}

// ldapOperation is the protocol operation of one LDAP message: its tag and
// its contents.
type ldapOperation struct {
	tag     byte
	content []byte
}

// ldapMaxMessages bounds how many messages of one answer are read.
const ldapMaxMessages = 16

// ldapOperations returns the protocol operations of the LDAP messages at
// the start of data (RFC 4511 s4.2: a sequence of the message ID and the
// operation). A message in the connectionless form of RFC 1798 s3 carries
// a distinguished name between the two, which is skipped.
func ldapOperations(data []byte) []ldapOperation {
	var out []ldapOperation
	for rest := data; len(rest) > 0 && len(out) < ldapMaxMessages; {
		tag, msg, next, ok := berRead(rest)
		if !ok || tag != berSequence {
			break
		}
		rest = next
		_, _, after, ok := berRead(msg) // messageID
		if !ok {
			continue
		}
		t, content, following, ok := berRead(after)
		if ok && t == berOctetString {
			t, content, _, ok = berRead(following)
		}
		if ok {
			out = append(out, ldapOperation{tag: t, content: content})
		}
	}
	return out
}

// rootDSEEntry reads the attribute list of one search result entry.
func rootDSEEntry(entry []byte) []string {
	_, _, attrs, ok := berRead(entry) // objectName
	if !ok {
		return nil
	}
	_, list, _, ok := berRead(attrs)
	if !ok {
		return nil
	}
	out := []string{"ldap=rootdse"}
	for len(list) > 0 {
		var one []byte
		var t byte
		if t, one, list, ok = berRead(list); !ok || t != berSequence {
			break
		}
		_, name, rest, ok := berRead(one)
		if !ok {
			continue
		}
		key := strings.ToLower(string(name))
		if !rootDSEAttributes[key] {
			continue
		}
		_, values, _, ok := berRead(rest)
		if !ok {
			continue
		}
		for i := 0; len(values) > 0 && i < ldapMaxValues; i++ {
			var v []byte
			if _, v, values, ok = berRead(values); !ok {
				break
			}
			out = append(out, "ldap_"+key+"="+string(v))
			if key == "defaultnamingcontext" {
				if domain := dnsDomainOf(string(v)); domain != "" {
					out = append(out, "ad_domain="+domain)
				}
			}
			if level, known := adFunctionalLevels[string(v)]; known && strings.HasSuffix(key, "functionality") {
				out = append(out, "ad_"+strings.TrimSuffix(key, "functionality")+"_level="+level)
			}
			if key == "supportedcapabilities" && string(v) == ldapActiveDirectory {
				out = append(out, "active_directory=yes")
			}
		}
	}
	return out
}

// dnsDomainOf turns a naming context such as "DC=lab,DC=example,DC=test"
// into the DNS domain it names, "lab.example.test" ([MS-ADTS] 3.1.1.1.5),
// or returns "" when it is not made of domain components only.
func dnsDomainOf(dn string) string {
	var labels []string
	for _, rdn := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(rdn), "=")
		if !ok || !strings.EqualFold(k, "DC") || v == "" {
			return ""
		}
		labels = append(labels, v)
	}
	return strings.Join(labels, ".")
}

// SMB1 NEGOTIATE response layout ([MS-CIFS] 2.2.3.1 and 2.2.4.52.2): the
// four-byte direct-TCP header, the 32-byte SMB header, then 17 parameter
// words for the "NT LM 0.12" dialect and the data bytes.
const (
	smb1TCPHeader     = 4
	smb1HeaderBytes   = 32
	smb1NTLMWordCount = 17
	// smb1SecurityModeOffset and smb1ChallengeLengthOffset are offsets
	// into the parameter words; smb1WordsBytes is their size.
	smb1SecurityModeOffset    = 2
	smb1CapabilitiesOffset    = 19
	smb1ChallengeLengthOffset = 33
	smb1WordsBytes            = 2 * smb1NTLMWordCount
	// smb1SigningRequired is the security mode bit that says the server
	// insists on signed messages; smb1CapUnicode and
	// smb1CapExtendedSecurity are capability bits.
	smb1SigningRequired     = 0x08
	smb1CapUnicode          = 0x00000004
	smb1CapExtendedSecurity = 0x80000000
)

// The SMB1 header's Flags byte, and its bit that marks a reply
// ([MS-CIFS] 2.2.3.1: SMB_FLAGS_REPLY).
const (
	smb1FlagsOffset = 9
	smb1FlagReply   = 0x80
)

// decodeSMB1 reads an SMB1 NEGOTIATE response: whether the server insists
// on signing and, for a server that does not use extended security, the
// domain and the computer name it states after its challenge.
func decodeSMB1(data []byte) []string {
	if len(data) < smb1TCPHeader+smb1HeaderBytes+1 || !bytes.Equal(data[smb1TCPHeader:smb1TCPHeader+4], []byte{0xFF, 'S', 'M', 'B'}) {
		return nil
	}
	if data[smb1TCPHeader+smb1FlagsOffset]&smb1FlagReply == 0 {
		// The header does not mark a reply: a request sent back, as an
		// echo service does, is not a server's answer.
		return nil
	}
	body := data[smb1TCPHeader+smb1HeaderBytes:]
	out := []string{"smb1=negotiate"}
	if body[0] != smb1NTLMWordCount || len(body) < 1+smb1WordsBytes+2 {
		return out
	}
	words := body[1 : 1+smb1WordsBytes]
	if words[smb1SecurityModeOffset]&smb1SigningRequired != 0 {
		out = append(out, "smb1_signing=required")
	} else {
		out = append(out, "smb1_signing=not_required")
	}
	caps := binary.LittleEndian.Uint32(words[smb1CapabilitiesOffset:])
	if caps&smb1CapExtendedSecurity != 0 {
		return out
	}
	rest := body[1+smb1WordsBytes+2:]
	challenge := int(words[smb1ChallengeLengthOffset])
	if challenge > len(rest) {
		return out
	}
	rest = rest[challenge:]
	var names []string
	for len(names) < 2 && len(rest) > 0 {
		var name string
		name, rest = cutName(rest, caps&smb1CapUnicode != 0)
		names = append(names, name)
	}
	if len(names) > 0 && names[0] != "" {
		out = append(out, "smb1_domain="+names[0])
	}
	if len(names) > 1 && names[1] != "" {
		out = append(out, "smb1_server="+names[1])
	}
	return out
}

// cutName reads one string ended by a zero, in UTF-16 when unicode is set
// and in single bytes otherwise, and returns it with what follows.
func cutName(b []byte, unicode bool) (string, []byte) {
	if !unicode {
		name, rest, _ := bytes.Cut(b, []byte{0})
		return strings.Map(printableOrSpace, string(name)), rest
	}
	for i := 0; i+1 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			return utf16String(b[:i]), b[i+2:]
		}
	}
	return utf16String(b[:len(b)&^1]), nil
}
