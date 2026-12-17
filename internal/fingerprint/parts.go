package fingerprint

import (
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/fields"
)

// Parts of an answer that is not a web page. Each names one field a
// service states, read by package fields, so that an entry can be written
// for the field alone and anchored at its start and end.
const (
	// PartBanner is the first line of a greeting with its reply code
	// ("220 ", "+OK ", "* OK ") taken off: the text a mail, news or file
	// transfer server introduces itself with.
	PartBanner = "banner"
	// PartSSHSoftware is what follows "SSH-2.0-" in an SSH server's
	// identification string: its software version and comment.
	PartSSHSoftware = "ssh-software"
	// PartTelnetText is a telnet server's first answer with its option
	// negotiation taken out.
	PartTelnetText = "telnet-text"
	// PartMySQLVersion is the server version a MySQL or MariaDB handshake
	// states.
	PartMySQLVersion = "mysql-version"
	// PartMySQLError is the message of the error a MySQL server sends in
	// place of its handshake, for example to an address it refuses.
	PartMySQLError = "mysql-error"
	// PartSNMPSysDescr is the system description an SNMP agent returns.
	PartSNMPSysDescr = "snmp-sysdescr"
	// PartSNMPSystem is the object identifier an SNMP agent returns for
	// itself, in dotted form, then a space and its system description:
	// "1.3.6.1.4.1.311.1.1.3.1.2 Hardware: x86 ...". The identifier names
	// the maker's product line and the description the build.
	PartSNMPSystem = "snmp-system"
	// PartDNSText is the text of the TXT record a name server returns for
	// "version.bind".
	PartDNSText = "dns-txt"
	// PartCertSubject and PartCertIssuer are the subject and the issuer of
	// the certificate a TLS server presents, as distinguished names.
	PartCertSubject = "x509-subject"
	PartCertIssuer  = "x509-issuer"
	// PartDecoded is a binary answer decoded into "key=value" lines, one
	// fact to a line (fields.Decode): "mssql_version=15.0.2000",
	// "ntlm_dns_domain=lab.example". It is read from the answers of the
	// probes package fields has a decoder for.
	PartDecoded = "decoded"
	// PartHASSHServer is the server HASSH of an SSH server's key exchange
	// initialisation (sshmsg.KexInit.HASSHServer): a digest of the
	// algorithms it offers, which names the SSH library and its settings.
	PartHASSHServer = "hassh-server"
)

// Probe IDs the parts above are read from. They are the IDs of package
// probe; they are written out here because package probe is the one that
// sends the probes and package fingerprint only reads answers.
const (
	probeGreeting      = "greeting"
	probeDNSVersion    = "dns-version-bind"
	probeUDPDNSVersion = "udp-dns-version-bind"
	probeUDPSNMPv1     = "udp-snmp-v1-get"
	probeUDPSNMPv2c    = "udp-snmp-v2c-get"
	probeSSHKexInit    = "ssh-kexinit"
	// ProbeCertificate is the name an entry uses to be matched against the
	// certificate a TLS server presented. No request carries it: the
	// scanner records the leaf certificate of every TLS handshake under
	// this name, in DER form.
	ProbeCertificate = "tls-certificate"
)

// Prefixes of the IDs of probes whose answers use HTTP's message format,
// whose parts are those of an HTTP answer.
const (
	rtspProbePrefix   = "rtsp-"
	sipProbePrefix    = "sip-"
	udpSIPProbePrefix = "udp-sip-"
)

// fieldPart is one part of a non-HTTP answer: the probes it may be read
// from and the function that reads it.
type fieldPart struct {
	probes []string
	read   func(probeID string, data []byte) (string, bool)
}

// fieldParts are the parts of answers that are not web pages.
var fieldParts = map[string]fieldPart{
	PartBanner:       {probes: []string{probeGreeting}, read: ignoreProbe(fields.Banner)},
	PartSSHSoftware:  {probes: []string{probeGreeting}, read: ignoreProbe(fields.SSHSoftware)},
	PartTelnetText:   {probes: []string{probeGreeting}, read: ignoreProbe(fields.TelnetText)},
	PartMySQLVersion: {probes: []string{probeGreeting}, read: ignoreProbe(fields.MySQLVersion)},
	PartMySQLError:   {probes: []string{probeGreeting}, read: ignoreProbe(fields.MySQLError)},
	PartSNMPSysDescr: {probes: []string{probeUDPSNMPv2c, probeUDPSNMPv1}, read: ignoreProbe(fields.SNMPSysDescr)},
	PartSNMPSystem:   {probes: []string{probeUDPSNMPv2c, probeUDPSNMPv1}, read: ignoreProbe(fields.SNMPSystem)},
	PartDNSText: {probes: []string{probeDNSVersion, probeUDPDNSVersion}, read: func(probeID string, data []byte) (string, bool) {
		return fields.DNSText(data, probeID == probeDNSVersion)
	}},
	PartCertSubject: {probes: []string{ProbeCertificate}, read: ignoreProbe(fields.CertificateSubject)},
	PartCertIssuer:  {probes: []string{ProbeCertificate}, read: ignoreProbe(fields.CertificateIssuer)},
	PartDecoded:     {probes: sortedDecoderProbes(), read: fields.Decode},
	PartHASSHServer: {probes: []string{probeSSHKexInit}, read: ignoreProbe(fields.HASSHServer)},
}

// sortedDecoderProbes lists the probes package fields decodes, in order,
// so that an error message naming them reads the same every time.
func sortedDecoderProbes() []string {
	ids := fields.DecoderProbes()
	slices.Sort(ids)
	return ids
}

// ignoreProbe adapts a reader that does not need to know which probe drew
// the answer.
func ignoreProbe(read func([]byte) (string, bool)) func(string, []byte) (string, bool) {
	return func(_ string, data []byte) (string, bool) { return read(data) }
}

// speaksHTTPFormat reports whether the answers to probe use HTTP's message
// format, so that the parts of an HTTP answer can be read from them.
func speaksHTTPFormat(probeID string) bool {
	return strings.HasPrefix(probeID, httpProbePrefix) || strings.HasPrefix(probeID, rtspProbePrefix) ||
		strings.HasPrefix(probeID, sipProbePrefix) || strings.HasPrefix(probeID, udpSIPProbePrefix)
}
