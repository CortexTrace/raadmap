package main

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// xmlFile is one file of a fingerprint collection kept as XML: a list of
// patterns, each with the values it states and example texts it must
// match.
type xmlFile struct {
	Matches      string           `xml:"matches,attr"`
	Protocol     string           `xml:"protocol,attr"`
	Fingerprints []xmlFingerprint `xml:"fingerprint"`
}

// xmlFingerprint is one pattern of such a file.
type xmlFingerprint struct {
	Pattern     string       `xml:"pattern,attr"`
	Flags       string       `xml:"flags,attr"`
	Description string       `xml:"description"`
	Examples    []xmlExample `xml:"example"`
	Params      []xmlParam   `xml:"param"`
}

// xmlExample is an example text with the values the pattern must give.
type xmlExample struct {
	Attrs []xml.Attr `xml:",any,attr"`
	Text  string     `xml:",chardata"`
}

// xmlParam is one value a pattern states: from a capture group (Pos above
// zero) or written out (Value, which may name other values in braces).
type xmlParam struct {
	Pos   int    `xml:"pos,attr"`
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

// target says where the fingerprints of one XML file go in RaadMap: the
// family file, the probe and part they are matched against, the service
// RaadMap reports and the word that names a server of that service when
// the file names only its maker.
type target struct {
	family  string
	service string
	probes  []string
	part    string
	layer   string
	word    string
}

// xmlTargets maps each XML file RaadMap reads to where its fingerprints
// go. A file that is not listed is not converted: it matches a field no
// RaadMap probe reads (or reads only after sign-in), and the converter
// says so.
var xmlTargets = map[string]target{
	"http_servers.xml":    {family: "converted-http-server", service: "http", probes: []string{"http-get"}, part: "header:Server", word: "web server"},
	"http_xpoweredby.xml": {family: "converted-http-server", service: "http", probes: []string{"http-get"}, part: "header:X-Powered-By", word: "web server"},
	"http_cookies.xml":    {family: "converted-http-cookie", service: "http", probes: []string{"http-get"}, part: "header:Set-Cookie", layer: "application", word: "web application"},
	"http_wwwauth.xml":    {family: "converted-http-auth", service: "http", probes: []string{"http-get"}, part: "header:WWW-Authenticate", layer: "application", word: "web application"},
	"html_title.xml":      {family: "converted-http-title", service: "http", probes: []string{"http-get"}, part: "title", layer: "application", word: "web application"},
	"ssh_banners.xml":     {family: "converted-ssh", service: "ssh", probes: []string{"greeting"}, part: "ssh-software", word: "SSH server"},
	"ftp_banners.xml":     {family: "converted-ftp", service: "ftp", probes: []string{"greeting"}, part: "banner", word: "FTP server"},
	"smtp_banners.xml":    {family: "converted-smtp", service: "smtp", probes: []string{"greeting"}, part: "banner", word: "SMTP server"},
	"pop_banners.xml":     {family: "converted-pop3", service: "pop3", probes: []string{"greeting"}, part: "banner", word: "POP3 server"},
	"imap_banners.xml":    {family: "converted-imap", service: "imap", probes: []string{"greeting"}, part: "banner", word: "IMAP server"},
	"nntp_banners.xml":    {family: "converted-nntp", service: "nntp", probes: []string{"greeting"}, part: "banner", word: "news server"},
	"telnet_banners.xml":  {family: "converted-telnet", service: "telnet", probes: []string{"greeting"}, part: "telnet-text", word: "telnet server"},
	"mysql_banners.xml":   {family: "converted-mysql", service: "mysql", probes: []string{"greeting"}, part: "mysql-version", word: "MySQL server"},
	"mysql_error.xml":     {family: "converted-mysql", service: "mysql", probes: []string{"greeting"}, part: "mysql-error", word: "MySQL server"},
	"snmp_sysdescr.xml":   {family: "converted-snmp", service: "snmp", probes: []string{"udp-snmp-v2c-get", "udp-snmp-v1-get"}, part: "snmp-sysdescr", word: "SNMP agent"},
	"snmp_sysobjid.xml":   {family: "converted-snmp", service: "snmp", probes: []string{"udp-snmp-v2c-get", "udp-snmp-v1-get"}, part: "snmp-system", word: "SNMP agent"},
	"dns_versionbind.xml": {family: "converted-dns", service: "dns", probes: []string{"dns-version-bind", "udp-dns-version-bind"}, part: "dns-txt", word: "DNS server"},
	"rtsp_servers.xml":    {family: "converted-rtsp", service: "rtsp", probes: []string{"rtsp-options"}, part: "header:Server", word: "RTSP server"},
	"sip_banners.xml":     {family: "converted-sip", service: "sip", probes: []string{"sip-options", "udp-sip-options"}, part: "header:Server", word: "SIP server"},
	"sip_user_agents.xml": {family: "converted-sip", service: "sip", probes: []string{"sip-options", "udp-sip-options"}, part: "header:User-Agent", word: "SIP server"},
	"x509_subjects.xml":   {family: "converted-x509", service: "tls", probes: []string{"tls-certificate"}, part: "x509-subject", word: "TLS server"},
	"x509_issuers.xml":    {family: "converted-x509", service: "tls", probes: []string{"tls-certificate"}, part: "x509-issuer", word: "TLS server"},
	"tls_jarm.xml":        {family: "converted-jarm", service: "tls", probes: []string{"tls-jarm"}, word: "TLS server"},
}

// Flags the XML files set on a pattern, and the Go flags they mean. Their
// "multiline" is the dot matching a line feed, and "^" and "$" always
// match at line ends in the engines the files were written for.
var xmlFlags = map[string]string{
	"REG_ICASE":       flagCaseless,
	"REG_DOT_NEWLINE": flagDotAll,
	"REG_MULTILINE":   flagDotAll,
}

// readXMLDir reads every XML file of dir that xmlTargets lists, in file
// name order, and reports the ones it skipped.
func readXMLDir(dir string, report *Report) (map[string]xmlFile, []string, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.xml"))
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(names)
	files := make(map[string]xmlFile)
	var order []string
	for _, path := range names {
		base := filepath.Base(path)
		if _, ok := xmlTargets[base]; !ok {
			report.skippedFile(base, "no RaadMap probe reads the field it matches")
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		var f xmlFile
		if err := xml.Unmarshal(raw, &f); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", base, err)
		}
		files[base] = f
		order = append(order, base)
	}
	return files, order, nil
}

// paramRef finds "{name}" references inside a written-out value.
var paramRef = regexp.MustCompile(`\{([a-z0-9_.]+)\}`)

// values resolves every param of a fingerprint into a RaadMap template: a
// capture group becomes "$n", a written-out value stays as written with
// each "{name}" it holds replaced by that name's own template.
func (fp xmlFingerprint) values() map[string]string {
	raw := make(map[string]string)
	for _, p := range fp.Params {
		if p.Pos > 0 {
			raw[p.Name] = "$" + strconv.Itoa(p.Pos)
		} else {
			raw[p.Name] = p.Value
		}
	}
	out := make(map[string]string, len(raw))
	for name, v := range raw {
		out[name] = paramRef.ReplaceAllStringFunc(v, func(ref string) string {
			inner := raw[strings.Trim(ref, "{}")]
			if strings.Contains(inner, "{") {
				return ""
			}
			return inner
		})
	}
	return out
}

// flagsOf returns the Go flags a fingerprint's flags attribute asks for,
// always with "m" so that "^" and "$" match at line ends.
func (fp xmlFingerprint) flagsOf() []string {
	flags := []string{flagLines}
	for _, f := range strings.Split(fp.Flags, ",") {
		if g, ok := xmlFlags[strings.TrimSpace(f)]; ok {
			flags = append(flags, g)
		}
	}
	return flags
}

// exampleText returns the text of an example, decoded when the file wrote
// it in base 64.
func (e xmlExample) exampleText() (string, bool) {
	for _, a := range e.Attrs {
		if a.Name.Local == "_encoding" {
			if a.Value != "base64" {
				return "", false
			}
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(e.Text), ""))
			if err != nil {
				return "", false
			}
			return string(b), true
		}
		if a.Name.Local == "_filename" {
			return "", false
		}
	}
	return e.Text, true
}

// expected returns the values an example says its pattern must give.
func (e xmlExample) expected() map[string]string {
	out := make(map[string]string)
	for _, a := range e.Attrs {
		if !strings.HasPrefix(a.Name.Local, "_") {
			out[a.Name.Local] = a.Value
		}
	}
	return out
}
