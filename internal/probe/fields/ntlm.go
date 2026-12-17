package fields

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// NTLM CHALLENGE_MESSAGE layout ([MS-NLMP] 2.2.1.2 and 2.2.2.1).
const (
	ntlmChallengeType    = 2
	ntlmFixedBytes       = 48
	ntlmVersionBytes     = 8
	ntlmFlagVersion      = 0x02000000
	ntlmFlagTargetInfo   = 0x00800000
	ntlmMaxAVPairs       = 32
	ntlmAVEnd            = 0
	ntlmAVNbComputerName = 1
	ntlmAVNbDomainName   = 2
	ntlmAVDNSComputer    = 3
	ntlmAVDNSDomain      = 4
	ntlmAVDNSTree        = 5
)

// ntlmSignature starts every NTLM message ([MS-NLMP] 2.2.1).
var ntlmSignature = []byte("NTLMSSP\x00")

// NTLMInfo is what a server states about itself in the challenge it sends
// to a client that offers NTLM sign-in, before any credential is given:
// the names of the computer and its domain, and the release of its
// operating system.
type NTLMInfo struct {
	// NetBIOSComputer and NetBIOSDomain are the computer's and the
	// domain's NetBIOS names; DNSComputer, DNSDomain and DNSTree their DNS
	// names and the forest's.
	NetBIOSComputer string
	NetBIOSDomain   string
	DNSComputer     string
	DNSDomain       string
	DNSTree         string
	// Version is the operating system release the server states, as
	// "major.minor.build", for example "10.0.20348"; empty when it sends
	// none.
	Version string
}

// NTLMChallenge finds an NTLM challenge message anywhere in data (it may
// be wrapped in SMB, in CredSSP or in an HTTP header already decoded) and
// reads what it states.
func NTLMChallenge(data []byte) (NTLMInfo, bool) {
	for off := 0; ; {
		i := bytes.Index(data[off:], ntlmSignature)
		if i < 0 {
			return NTLMInfo{}, false
		}
		msg := data[off+i:]
		if info, ok := parseChallenge(msg); ok {
			return info, true
		}
		off += i + len(ntlmSignature)
	}
}

// parseChallenge reads a challenge message that starts at msg[0].
func parseChallenge(msg []byte) (NTLMInfo, bool) {
	if len(msg) < ntlmFixedBytes || binary.LittleEndian.Uint32(msg[8:12]) != ntlmChallengeType {
		return NTLMInfo{}, false
	}
	var info NTLMInfo
	flags := binary.LittleEndian.Uint32(msg[20:24])
	if flags&ntlmFlagVersion != 0 && len(msg) >= ntlmFixedBytes+ntlmVersionBytes {
		v := msg[ntlmFixedBytes:]
		info.Version = fmt.Sprintf("%d.%d.%d", v[0], v[1], binary.LittleEndian.Uint16(v[2:4]))
	}
	if flags&ntlmFlagTargetInfo == 0 {
		return info, true
	}
	size := int(binary.LittleEndian.Uint16(msg[40:42]))
	offset := int(binary.LittleEndian.Uint32(msg[44:48]))
	if offset < ntlmFixedBytes || offset+size > len(msg) {
		return info, true
	}
	pairs := msg[offset : offset+size]
	for range ntlmMaxAVPairs {
		if len(pairs) < 4 {
			break
		}
		id := binary.LittleEndian.Uint16(pairs[0:2])
		n := int(binary.LittleEndian.Uint16(pairs[2:4]))
		if id == ntlmAVEnd || 4+n > len(pairs) {
			break
		}
		value := utf16String(pairs[4 : 4+n])
		switch id {
		case ntlmAVNbComputerName:
			info.NetBIOSComputer = value
		case ntlmAVNbDomainName:
			info.NetBIOSDomain = value
		case ntlmAVDNSComputer:
			info.DNSComputer = value
		case ntlmAVDNSDomain:
			info.DNSDomain = value
		case ntlmAVDNSTree:
			info.DNSTree = value
		}
		pairs = pairs[4+n:]
	}
	return info, true
}

// utf16String decodes little-endian UTF-16 and bounds it.
func utf16String(b []byte) string {
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	s := string(utf16.Decode(units))
	if len(s) > maxValueBytes {
		s = s[:maxValueBytes]
	}
	return s
}

// lines writes the information as "key=value" lines, the form of a
// decoded answer (see Decode).
func (n NTLMInfo) lines() []string {
	var out []string
	add := func(key, value string) {
		if value != "" {
			out = append(out, key+"="+value)
		}
	}
	add("ntlm_netbios_computer", n.NetBIOSComputer)
	add("ntlm_netbios_domain", n.NetBIOSDomain)
	add("ntlm_dns_computer", n.DNSComputer)
	add("ntlm_dns_domain", n.DNSDomain)
	add("ntlm_dns_tree", n.DNSTree)
	add("ntlm_os_version", n.Version)
	add("windows", WindowsRelease(n.Version))
	return out
}

// windowsBuilds names the Windows release of a build number, as Microsoft
// publishes them in its release information for Windows and Windows Server
// (https://learn.microsoft.com/windows/release-health/release-information and
// https://learn.microsoft.com/windows/release-health/windows-server-release-info).
// A build shared by a client and a server release names both.
var windowsBuilds = map[string]string{
	"5.0.2195":   "Windows 2000",
	"5.1.2600":   "Windows XP",
	"5.2.3790":   "Windows Server 2003",
	"6.0.6001":   "Windows Vista or Server 2008",
	"6.0.6002":   "Windows Vista or Server 2008",
	"6.1.7600":   "Windows 7 or Server 2008 R2",
	"6.1.7601":   "Windows 7 or Server 2008 R2",
	"6.2.9200":   "Windows 8 or Server 2012",
	"6.3.9600":   "Windows 8.1 or Server 2012 R2",
	"10.0.10240": "Windows 10 1507",
	"10.0.14393": "Windows 10 1607 or Server 2016",
	"10.0.17763": "Windows 10 1809 or Server 2019",
	"10.0.19041": "Windows 10 2004",
	"10.0.19044": "Windows 10 21H2",
	"10.0.19045": "Windows 10 22H2",
	"10.0.20348": "Windows Server 2022",
	"10.0.22000": "Windows 11 21H2",
	"10.0.22621": "Windows 11 22H2",
	"10.0.22631": "Windows 11 23H2",
	"10.0.25398": "Windows Server 23H2",
	"10.0.26100": "Windows 11 24H2 or Server 2025",
}

// WindowsRelease names the Windows release of a "major.minor.build"
// version, or returns "" when the build is not one Microsoft lists.
func WindowsRelease(version string) string {
	return windowsBuilds[strings.TrimSpace(version)]
}
