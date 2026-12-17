package output

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// This file builds what the HTML report shows of one port: its row in the
// table of its host, and beneath the row what the service states, its
// vulnerabilities and the answers that identified it.

// htmlPort is one reported port as the page shows it.
type htmlPort struct {
	// Anchor names the port inside the page. It is built from positions
	// and holds nothing of the scan.
	Anchor string
	// Port and Protocol locate the port; State is its state and StateClass
	// the class that colours it, one of the port states or "other".
	Port                        int
	Protocol, State, StateClass string
	// Reason says why the port is in its state.
	Reason string
	// Service, Product and Version are the columns that name what answers.
	Service, Product, Version string
	// TLS sums up the TLS session in a few words, or is "".
	TLS string
	// Identifiers are the product identifiers (CPE 2.3) of the port.
	Identifiers []string
	// Sections are the groups of labelled lines beneath the row: the front
	// server, SSH, HTTP, TLS and where the result came from.
	Sections []htmlSection
	// Vulnerabilities is what may apply to the port's products, or nil.
	Vulnerabilities *htmlVulnerabilities
	// Unidentified holds the sentences about a service nothing specific
	// matched; it is empty for an identified one.
	Unidentified []string
	// Evidence quotes the answers behind the result, each under the probes
	// that drew it; EvidenceNote explains the quoting.
	Evidence     []htmlEvidence
	EvidenceNote string
	// Notes are remarks about the port, such as that its identification
	// ran out of time.
	Notes []string
}

// HasDetail reports whether anything is shown beneath the port's row.
func (p htmlPort) HasDetail() bool {
	return len(p.Sections) > 0 || p.Vulnerabilities != nil || len(p.Unidentified) > 0 || len(p.Evidence) > 0 || len(p.Notes) > 0
}

// htmlSection is a titled group of labelled lines.
type htmlSection struct {
	// Title names the group, for example "TLS".
	Title string
	// Fields are its lines.
	Fields []htmlField
}

// htmlEvidence is one quoted answer of a service.
type htmlEvidence struct {
	// Title names the probes the answer came from, whether it was inside
	// TLS and whether the quote is the whole answer.
	Title string
	// Data is the answer as quoted: printable characters only.
	Data string
}

// newHTMLPort builds the view of one port. anchor names it inside the page,
// scan is the report's scan type, which words a reason the record left out,
// and now is the moment its certificate is measured from.
func newHTMLPort(rec Record, anchor, scan string, now time.Time) htmlPort {
	port := htmlPort{
		Anchor:          anchor,
		Port:            rec.Port,
		Protocol:        clean(rec.Protocol),
		State:           clean(rec.State),
		StateClass:      stateClass(rec.State),
		Reason:          clean(reasonText(scan, rec)),
		Service:         clean(serviceLabel(rec, tlsTunnelText)),
		Product:         clean(rec.Product),
		Version:         clean(versionWithoutProduct(rec)),
		TLS:             tlsSummary(rec.TLS),
		Identifiers:     cleanAll(rec.CPE),
		Vulnerabilities: newHTMLVulnerabilities(rec),
		Unidentified:    unidentifiedText(rec),
	}
	port.Sections = portSections(rec, now)
	port.Evidence = evidence(rec)
	if len(port.Evidence) > 0 {
		port.EvidenceNote = quotingNote
	}
	if rec.StoppedOnBudget {
		port.Notes = append(port.Notes, budgetNote)
	}
	if rec.KeptToOwnProtocol {
		port.Notes = append(port.Notes, fragileNote)
	}
	return port
}

// stateClass returns the class that colours a port's state: the state
// itself when it is one RaadMap reports, and "other" for anything else, so
// that no text of a record ever becomes the name of a class.
func stateClass(state string) string {
	switch state {
	case StateOpen, StateClosed, StateFiltered:
		return state
	default:
		return "other"
	}
}

// versionWithoutProduct is the version column of a port: what the readable
// report prints after the product (see versionText), which has a column of
// its own here.
func versionWithoutProduct(rec Record) string {
	rec.Product = ""
	return versionText(rec)
}

// tlsSummary sums up a TLS session for the table: the protocol and, when
// the certificate has expired or signs itself, that it does.
func tlsSummary(info *tlsinfo.Info) string {
	if info == nil {
		return ""
	}
	parts := []string{clean(info.Version)}
	if c := info.Certificate; c != nil {
		if c.Expired {
			parts = append(parts, "certificate expired")
		}
		if c.SelfSigned {
			parts = append(parts, "self-signed")
		}
	}
	return joinNonEmpty(", ", parts...)
}

// portSections builds the groups of lines beneath a port's row, in the
// order the readable report prints them.
func portSections(rec Record, now time.Time) []htmlSection {
	var sections []htmlSection
	add := func(title string, fields []htmlField) {
		if len(fields) > 0 {
			sections = append(sections, htmlSection{Title: title, Fields: fields})
		}
	}
	add("Front server", frontServerFields(rec.Via))
	add("SSH", sshFields(rec.SSH))
	add("HTTP", httpFields(rec.HTTP))
	add("TLS", tlsFields(rec.TLS, now))
	add("Identification", provenanceFields(rec))
	return sections
}

// fieldList collects labelled lines, leaving out those with no value.
type fieldList []htmlField

// add appends a line with one value, when it has one.
func (l *fieldList) add(label, value string) {
	if value != "" {
		*l = append(*l, htmlField{Label: label, Values: []string{value}})
	}
}

// addCode appends a line of identifiers or names as typed, when there are
// any.
func (l *fieldList) addCode(label string, values ...string) {
	if kept := nonEmpty(values); len(kept) > 0 {
		*l = append(*l, htmlField{Label: label, Values: kept, Code: true})
	}
}

// frontServerFields names the server in front of the application the row
// names, for example a reverse proxy.
func frontServerFields(via *Via) []htmlField {
	if via == nil {
		return nil
	}
	var fields fieldList
	fields.add("Product", clean(joinNonEmpty(" ", via.Product, via.Version))+", in front of the application named in the row")
	fields.addCode("Fingerprint", clean(via.FingerprintID))
	return fields
}

// sshFields is what an SSH server states before any sign-in.
func sshFields(info *SSHInfo) []htmlField {
	if info == nil {
		return nil
	}
	var fields fieldList
	fields.add("Identification", joinNonEmpty(", ",
		htmlLabelled("protocol", info.Protocol), htmlLabelled("software", info.Software), htmlLabelled("comment", info.Comment)))
	fields.add("Distribution", joinNonEmpty(", ", clean(info.Distribution), htmlLabelled("package revision", info.PackageRevision)))
	fields.addCode("Key exchange", joinList(cleanAll(info.KeyExchange)))
	if len(info.KeyExchange) > 0 {
		fields.add("Post-quantum", postQuantumText(info.KeyExchange, 0))
	}
	fields.addCode("Host keys", joinList(cleanAll(info.HostKeys)))
	fields.addCode("Ciphers", joinList(cleanAll(info.Ciphers)))
	fields.addCode("MACs", joinList(cleanAll(info.MACs)))
	fields.addCode("Compression", joinList(cleanAll(info.Compression)))
	return fields
}

// httpFields is what a web server's answers state.
func httpFields(info *HTTPInfo) []htmlField {
	if info == nil {
		return nil
	}
	var fields fieldList
	if info.Status != 0 {
		fields.add("Status", strconv.Itoa(info.Status))
	}
	fields.add("Title", clean(info.Title))
	fields.add("Server", clean(info.Server))
	fields.add("Powered by", clean(info.PoweredBy))
	fields.add("Content type", clean(info.ContentType))
	fields.add("Generator", clean(info.Generator))
	fields.add("Redirects to", clean(info.Location))
	fields.add("Methods", joinList(cleanAll(info.Methods)))
	fields.addCode("Headers", headerLines(info.Headers)...)
	return fields
}

// headerLines returns response headers as "Name: value" lines in name
// order.
func headerLines(headers map[string]string) []string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	lines := make([]string, len(names))
	for i, name := range names {
		lines[i] = clean(name) + ": " + clean(headers[name])
	}
	return lines
}

// tlsFields is the TLS session and the server's certificate.
func tlsFields(info *tlsinfo.Info, now time.Time) []htmlField {
	if info == nil {
		return nil
	}
	var fields fieldList
	fields.add("Protocol", clean(info.Version))
	fields.addCode("Cipher suite", clean(info.CipherSuite))
	fields.add("Application protocol", clean(info.ALPN))
	fields.add("Key exchange", keyExchangeText(info.KeyExchange))
	fields.addCode("JARM", clean(info.JARM))
	c := info.Certificate
	if c == nil {
		return fields
	}
	fields.addCode("Subject", clean(c.Subject))
	issuer := clean(c.Issuer)
	if c.SelfSigned {
		issuer = joinNonEmpty(" ", issuer, "(self-signed)")
	}
	fields.addCode("Issuer", issuer)
	fields.addCode("Names", cleanAll(c.DNSNames)...)
	key := clean(c.KeyType)
	if c.KeyBits > 0 {
		key = joinNonEmpty(", ", key, fmt.Sprintf("%d bits", c.KeyBits))
	}
	fields.add("Key", key)
	fields.add("Valid", validityText(*c, now))
	return fields
}

// provenanceFields says where a port's result came from: the entry of the
// database that matched.
func provenanceFields(rec Record) []htmlField {
	var fields fieldList
	fields.addCode("Fingerprint", clean(rec.FingerprintID))
	return fields
}

// unidentifiedText is what the page says of a service nothing specific in
// the database matched: that it is unidentified, what its port number
// suggests, and how to describe it to the database.
func unidentifiedText(rec Record) []string {
	if !unidentified(rec) {
		return nil
	}
	text := []string{noFingerprintText}
	if rec.ServiceGuess != "" {
		text = append(text, registeredForLabel+`"`+clean(rec.ServiceGuess)+`"`+fmt.Sprintf(guessFromNumberText, rec.Port))
	}
	if len(rec.Answers) == 0 {
		return append(text, nothingQuotedText)
	}
	return append(text, describeHowTo)
}

// evidence returns the answers behind a port's result: every distinct
// answer of an unidentified service, each under the probes that drew it, or
// the one answer an identification came from.
func evidence(rec Record) []htmlEvidence {
	groups := groupAnswers(rec.Answers)
	if len(groups) == 0 && rec.Evidence != nil {
		groups = []answerGroup{{Probes: []string{rec.Evidence.Probe}, Answer: *rec.Evidence}}
	}
	quoted := make([]htmlEvidence, len(groups))
	for i, group := range groups {
		quoted[i] = htmlEvidence{Title: evidenceTitle(group), Data: Printable(group.Answer.Data)}
	}
	return quoted
}

// evidenceTitle names the probes an answer came from, whether it was inside
// TLS and whether the quote is the whole answer.
func evidenceTitle(group answerGroup) string {
	title := plural(len(group.Probes), "Probe ", "Probes ") + strings.Join(cleanAll(group.Probes), ", ")
	if group.Answer.OverTLS {
		title += ", inside TLS"
	}
	if group.Answer.Truncated {
		title += fmt.Sprintf(", first %d bytes", EvidenceMaxBytes)
	}
	return title
}
