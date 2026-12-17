package fields

import (
	"encoding/base64"
	"strconv"
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/httpmsg"
)

// Probe IDs whose answers this package decodes. Package probe sends the
// requests under the same IDs.
const (
	ProbeMSSQLPrelogin  = "mssql-prelogin"
	ProbeRDPNegotiate   = "rdp-negotiate"
	ProbeSMBNTLM        = "smb-ntlm"
	ProbeSMB1Negotiate  = "smb1-negotiate"
	ProbeKerberos       = "kerberos-as-req"
	ProbeKpasswd        = "kpasswd"
	ProbeEPM            = "msrpc-epm"
	ProbeWSManNTLM      = "http-wsman-ntlm"
	ProbeLDAPRootDSE    = "ldap-rootdse"
	ProbeOracleTNS      = "oracle-tns"
	ProbeJDWP           = "jdwp-handshake"
	ProbeJavaRMI        = "java-rmi"
	ProbeRPCBind        = "rpcbind-dump"
	ProbeModbus         = "modbus-device-id"
	ProbeCassandra      = "cassandra-options"
	ProbeDB2            = "db2-excsat"
	ProbePPTP           = "pptp-start-control"
	ProbeS7             = "s7-identify"
	ProbeENIP           = "enip-list-identity"
	ProbeMemcachedStats = "memcached-stats"
	ProbeUDPIPMI        = "udp-ipmi-auth-caps"
	ProbeUDPOpenVPN     = "udp-openvpn-reset"
	// The UDP forms of the domain controller's requests.
	ProbeUDPKerberos    = "udp-kerberos-as-req"
	ProbeUDPKpasswd     = "udp-kpasswd"
	ProbeUDPLDAPPing    = "udp-ldap-ping"
	ProbeUDPLDAPRootDSE = "udp-ldap-rootdse"
)

// decoders maps a probe ID to the function that turns its answer into
// "key=value" lines.
var decoders = map[string]func([]byte) []string{
	ProbeMSSQLPrelogin:  decodeMSSQL,
	ProbeRDPNegotiate:   decodeRDP,
	ProbeSMBNTLM:        decodeNTLMOnly,
	ProbeSMB1Negotiate:  decodeSMB1,
	ProbeKerberos:       decodeKerberos,
	ProbeKpasswd:        decodeKpasswd,
	ProbeEPM:            decodeEPM,
	ProbeWSManNTLM:      decodeWSMan,
	ProbeLDAPRootDSE:    decodeRootDSE,
	ProbeOracleTNS:      decodeOracle,
	ProbeJDWP:           decodeJDWP,
	ProbeJavaRMI:        decodeRMI,
	ProbeRPCBind:        decodeRPCBind,
	ProbeModbus:         decodeModbus,
	ProbeCassandra:      decodeCassandra,
	ProbeDB2:            decodeDB2,
	ProbePPTP:           decodePPTP,
	ProbeS7:             decodeS7,
	ProbeENIP:           decodeENIP,
	ProbeMemcachedStats: decodeMemcachedStats,
	ProbeUDPIPMI:        decodeIPMI,
	ProbeUDPOpenVPN:     decodeOpenVPN,
	// A datagram carries a Kerberos or LDAP message without the length
	// prefix TCP puts before it (RFC 4120 s7.2.1; RFC 3244 s2).
	ProbeUDPKerberos:    krbErrorLines,
	ProbeUDPKpasswd:     decodeKpasswdDatagram,
	ProbeUDPLDAPPing:    decodeLDAPPing,
	ProbeUDPLDAPRootDSE: decodeRootDSE,
}

// HasDecoder reports whether the answers to probeID can be decoded.
func HasDecoder(probeID string) bool {
	_, ok := decoders[probeID]
	return ok
}

// DecoderProbes lists the probe IDs whose answers can be decoded.
func DecoderProbes() []string {
	out := make([]string, 0, len(decoders))
	for id := range decoders {
		out = append(out, id)
	}
	return out
}

// Decode turns the answer to probeID into "key=value" lines, one fact to a
// line, for a fingerprint to match: "mssql_version=15.0.2000", or
// "ntlm_dns_domain=lab.example". A binary answer becomes text a pattern
// can read, and a key appears only when the answer states it. It reports
// false when the answer is not one of the protocol's, or states nothing.
func Decode(probeID string, data []byte) (string, bool) {
	decode, ok := decoders[probeID]
	if !ok || len(data) == 0 {
		return "", false
	}
	lines := decode(data)
	if len(lines) == 0 {
		return "", false
	}
	for i, l := range lines {
		lines[i] = strings.Map(printableOrSpace, l)
	}
	out := strings.Join(lines, "\n")
	if len(out) > maxDecodedBytes {
		out = out[:maxDecodedBytes]
	}
	return out, true
}

// maxDecodedBytes bounds a decoded answer.
const maxDecodedBytes = 4096

// printableOrSpace keeps a character a pattern can match and turns a
// control character, which would break the one-fact-a-line form, into a
// space.
func printableOrSpace(r rune) rune {
	if r < ' ' || r == 0x7F {
		return ' '
	}
	return r
}

// decodeNTLMOnly decodes an answer whose only content of note is an NTLM
// challenge.
func decodeNTLMOnly(data []byte) []string {
	info, ok := NTLMChallenge(data)
	if !ok {
		return nil
	}
	return append([]string{"ntlm=challenge"}, info.lines()...)
}

// decodeWSMan reads WinRM's answer to a request carrying an NTLM
// NEGOTIATE: the status, the Server header and the NTLM challenge carried
// in base 64 in a WWW-Authenticate header (RFC 4559 s4.2).
func decodeWSMan(data []byte) []string {
	answer, ok := httpmsg.Parse(data)
	if !ok {
		return nil
	}
	out := []string{"http_status=" + strconv.Itoa(answer.Status)}
	if server := answer.Header("Server"); server != "" {
		out = append(out, "http_server="+server)
	}
	for _, value := range answer.HeaderValues("WWW-Authenticate") {
		scheme, token, _ := strings.Cut(strings.TrimSpace(value), " ")
		out = append(out, "http_auth_scheme="+scheme)
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
		if err != nil {
			continue
		}
		if info, ok := NTLMChallenge(raw); ok {
			out = append(out, "ntlm=challenge")
			out = append(out, info.lines()...)
		}
	}
	return out
}
