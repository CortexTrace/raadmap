package fields

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// This file reads a domain controller's answer to an LDAP ping ([MS-ADTS]
// 6.3.3): a search result entry whose one attribute, Netlogon, holds a
// structure that names the forest, the domain, the controller and its
// site, and says which roles the controller holds.

// Operation codes of the answer ([MS-ADTS] 6.3.1.3).
const (
	logonSAMLogonResponse   = 19
	logonSAMPauseResponse   = 20
	logonSAMUserUnknown     = 21
	logonSAMLogonResponseEx = 23
	logonSAMPauseResponseEx = 24
	logonSAMUserUnknownEx   = 25
)

// netlogonOpcodes names the operation codes the decoder reports.
var netlogonOpcodes = map[uint16]string{
	logonSAMLogonResponse:   "LOGON_SAM_LOGON_RESPONSE",
	logonSAMPauseResponse:   "LOGON_SAM_PAUSE_RESPONSE",
	logonSAMUserUnknown:     "LOGON_SAM_USER_UNKNOWN",
	logonSAMLogonResponseEx: "LOGON_SAM_LOGON_RESPONSE_EX",
	logonSAMPauseResponseEx: "LOGON_SAM_PAUSE_RESPONSE_EX",
	logonSAMUserUnknownEx:   "LOGON_SAM_USER_UNKNOWN_EX",
}

// dsFlags names the bits of the Flags field, lowest first ([MS-ADTS]
// 6.3.1.2, DS_FLAG options).
var dsFlags = []struct {
	bit  uint32
	name string
}{
	{0x00000001, "PDC"}, {0x00000004, "GC"}, {0x00000008, "LDAP"}, {0x00000010, "DS"},
	{0x00000020, "KDC"}, {0x00000040, "TIMESERV"}, {0x00000080, "CLOSEST"}, {0x00000100, "WRITABLE"},
	{0x00000200, "GOOD_TIMESERV"}, {0x00000400, "NDNC"}, {0x00000800, "SELECT_SECRET_DOMAIN_6"},
	{0x00001000, "FULL_SECRET_DOMAIN_6"}, {0x00002000, "WS"}, {0x00004000, "DS_8"}, {0x00008000, "DS_9"},
	{0x00010000, "DS_10"}, {0x00040000, "DS_13"}, {0x20000000, "DNS_CONTROLLER"},
	{0x40000000, "DNS_DOMAIN"}, {0x80000000, "DNS_FOREST"},
}

// dsFlagDS is the bit a domain controller always sets ([MS-ADTS] 6.3.3.2).
const dsFlagDS = 0x00000010

// Layout of NETLOGON_SAM_LOGON_RESPONSE_EX ([MS-ADTS] 6.3.1.9): the
// operation code and a reserved field of two octets each, the flags, then
// the domain's GUID, then the names.
const (
	netlogonExFixedBytes = 2 + 2 + 4 + guidBytes
	guidBytes            = 16
)

// netlogonExNames are the names the structure holds after its fixed part,
// in order, each under the key the decoder reports it with; "" marks the
// user name, which RaadMap's ping never asks about and does not report.
var netlogonExNames = []string{
	"ad_forest", "ad_domain", "ad_dc_name", "ad_netbios_domain", "ad_netbios_computer",
	"", "ad_dc_site", "ad_client_site",
}

// netlogonAttribute is the attribute that carries the answer, compared
// without regard to case as LDAP attribute names are (RFC 4512 s2.5).
const netlogonAttribute = "netlogon"

// decodeLDAPPing reads the answer to an LDAP ping: the operation code of
// the Netlogon structure and, for the extended form, the flags, the
// domain's GUID and the names.
func decodeLDAPPing(data []byte) []string {
	for _, op := range ldapOperations(data) {
		if op.tag != ldapSearchResultEntry {
			continue
		}
		if value, ok := netlogonValue(op.content); ok {
			return append([]string{"ldap=netlogon"}, netlogonLines(value)...)
		}
	}
	return nil
}

// netlogonValue returns the value of the Netlogon attribute of a search
// result entry.
func netlogonValue(entry []byte) ([]byte, bool) {
	_, _, attrs, ok := berRead(entry) // objectName
	if !ok {
		return nil, false
	}
	_, list, _, ok := berRead(attrs)
	if !ok {
		return nil, false
	}
	for len(list) > 0 {
		var one []byte
		if _, one, list, ok = berRead(list); !ok {
			return nil, false
		}
		_, name, rest, ok := berRead(one)
		if !ok || !strings.EqualFold(string(name), netlogonAttribute) {
			continue
		}
		_, values, _, ok := berRead(rest)
		if !ok {
			return nil, false
		}
		_, value, _, ok := berRead(values)
		return value, ok
	}
	return nil, false
}

// netlogonLines reads the Netlogon structure. Every form begins with its
// operation code; only the extended form, which RaadMap asks for, is read
// further.
func netlogonLines(v []byte) []string {
	if len(v) < 2 {
		return nil
	}
	opcode := binary.LittleEndian.Uint16(v)
	name, known := netlogonOpcodes[opcode]
	if !known {
		name = strconv.Itoa(int(opcode))
	}
	out := []string{"netlogon_opcode=" + name}
	if opcode < logonSAMLogonResponseEx || opcode > logonSAMUserUnknownEx || len(v) < netlogonExFixedBytes {
		return out
	}
	flags := binary.LittleEndian.Uint32(v[4:8])
	out = append(out, fmt.Sprintf("ad_dc_flags=0x%08x", flags))
	var names []string
	for _, f := range dsFlags {
		if flags&f.bit != 0 {
			names = append(names, f.name)
		}
	}
	if len(names) > 0 {
		out = append(out, "ad_dc_roles="+strings.Join(names, ","))
	}
	if flags&dsFlagDS != 0 {
		out = append(out, "active_directory=yes")
	}
	out = append(out, "ad_domain_guid="+guidText(v[8:8+guidBytes]))
	at := netlogonExFixedBytes
	for _, key := range netlogonExNames {
		value, next, ok := compressedName(v, at)
		if !ok {
			break
		}
		at = next
		if key != "" && value != "" {
			out = append(out, key+"="+value)
		}
	}
	return out
}

// guidText writes a GUID as MS-DTYP 2.3.4 lays it out: three
// little-endian fields of four, two and two octets, then eight octets in
// order, in the usual hyphenated form.
func guidText(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b[0:4]),
		binary.LittleEndian.Uint16(b[4:6]), binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16])
}

// DNS name compression (RFC 1035 s4.1.4): a length octet with its two top
// bits set starts a pointer, whose other fourteen bits are the offset of
// the rest of the name from the start of the message, here the start of
// the Netlogon structure ([MS-ADTS] 6.3.7).
const (
	namePointerMask  = 0xC0
	namePointerBytes = 2
	nameOffsetMask   = 0x3FFF
	// nameMaxJumps bounds the pointers followed for one name, so that a
	// loop of pointers in a hostile answer ends.
	nameMaxJumps = 16
	// nameMaxBytes is the longest name RFC 1035 s2.3.4 allows.
	nameMaxBytes = 255
)

// compressedName reads the name at offset at of v and returns it, dotted,
// with the offset that follows it in v.
func compressedName(v []byte, at int) (string, int, bool) {
	var labels []string
	next, jumped, size := 0, false, 0
	for jumps := 0; ; {
		if at >= len(v) {
			return "", 0, false
		}
		n := int(v[at])
		switch {
		case n == 0:
			if !jumped {
				next = at + 1
			}
			return strings.Join(labels, "."), next, true
		case n&namePointerMask == namePointerMask:
			if at+namePointerBytes > len(v) || jumps >= nameMaxJumps {
				return "", 0, false
			}
			if !jumped {
				next = at + namePointerBytes
				jumped = true
			}
			at = int(binary.BigEndian.Uint16(v[at:]) & nameOffsetMask)
			jumps++
		case n&namePointerMask != 0:
			return "", 0, false
		default:
			if at+1+n > len(v) || size+n+1 > nameMaxBytes {
				return "", 0, false
			}
			labels = append(labels, string(v[at+1:at+1+n]))
			size += n + 1
			at += 1 + n
		}
	}
}
