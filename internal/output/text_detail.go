package output

import (
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/cortextrace/raadmap/internal/tlsinfo"

	"github.com/cortextrace/raadmap/internal/colour"
)

// This file writes the lines under a port's row in the text report: what the
// service states about itself beyond product and version.

// Words and layouts of the detail lines.
const (
	// certificateDateLayout is how a certificate's validity dates are written.
	certificateDateLayout = "2006-01-02"
	// hoursPerDay converts a duration to whole days.
	hoursPerDay = 24
	// budgetNote explains a port whose identification was cut short.
	budgetNote = NoteLabel + "Identification stopped when the time allowed for one port ran out (-port-budget), " +
		"so a missing service or version may be the limit's doing, not the service's."
	// fragileNote explains a fragile port that heard only its own protocol.
	fragileNote = NoteLabel + "Only this port's own protocol was asked: industrial controllers and printers use it, " +
		"and may stop or print on a request written for another protocol. --probe-fragile-ports sends every probe."
)

// portDetail writes everything known about one port beneath its row.
func (t *textReport) portDetail(rec Record) {
	t.frontServer(rec.Via)
	t.identifiers(rec.CPE)
	t.ssh(rec.SSH)
	t.http(rec.HTTP)
	t.tls(rec.TLS)
	t.vulnerabilities(rec)
	t.notIdentified(rec)
	if rec.StoppedOnBudget {
		t.opened(portIndent, colour.Note, NoteOpening, budgetNote)
	}
	if rec.KeptToOwnProtocol {
		t.opened(portIndent, colour.Note, NoteOpening, fragileNote)
	}
	t.provenance(rec)
}

// frontServer names the server in front of the application the version
// column names, for example a reverse proxy, with its version when it stated
// one.
func (t *textReport) frontServer(via *Via) {
	if via == nil {
		return
	}
	server := joinNonEmpty(" ", via.Product, via.Version)
	t.field(portIndent, "Front server", bounded(server, textFieldLimit)+", in front of the application named above")
}

// identifiers lists the product identifiers (CPE 2.3) of the port's product.
func (t *textReport) identifiers(cpe []string) {
	if items, omitted := boundedList(cpe, t.opts.listLimit(), textFieldLimit); len(items) > 0 {
		t.list(portIndent, "Identifiers", items, omitted)
	}
}

// labelled returns "label value", or nothing when there is no value.
func labelled(label, value string) string {
	if value == "" {
		return ""
	}
	return label + " " + bounded(value, textFieldLimit)
}

// ssh writes what an SSH server states before sign-in: its identification
// string, the distribution build, and every algorithm it offers, naming the
// post-quantum key exchange methods among them.
func (t *textReport) ssh(info *SSHInfo) {
	if info == nil {
		return
	}
	t.styledLine(portIndent, colour.Label, "SSH")
	t.optional(sectionIndent, "Identification", joinNonEmpty(", ",
		labelled("protocol", info.Protocol), labelled("software", info.Software), labelled("comment", info.Comment)))
	t.optional(sectionIndent, "Distribution", joinNonEmpty(", ",
		bounded(info.Distribution, textFieldLimit), labelled("package revision", info.PackageRevision)))
	t.algorithms("Key exchange", info.KeyExchange)
	if len(info.KeyExchange) > 0 {
		t.field(sectionIndent, "Post-quantum", postQuantumText(info.KeyExchange, t.opts.listLimit()))
	}
	t.algorithms("Host keys", info.HostKeys)
	t.algorithms("Ciphers", info.Ciphers)
	t.algorithms("MACs", info.MACs)
	t.algorithms("Compression", info.Compression)
}

// algorithms writes one list of algorithms in the server's order of
// preference.
func (t *textReport) algorithms(label string, names []string) {
	if items, omitted := boundedList(names, t.opts.listLimit(), textFieldLimit); len(items) > 0 {
		t.list(sectionIndent, label, items, omitted)
	}
}

// postQuantumText names the post-quantum methods in a key exchange list, or
// says that the server offers none.
func postQuantumText(keyExchange []string, limit int) string {
	names, omitted := boundedList(postQuantumNames(keyExchange), limit, textFieldLimit)
	if len(names) == 0 {
		return "none offered"
	}
	return listText(names, omitted)
}

// http writes what a web server's answers state: the status, the page's
// title, the server and framework headers, the methods it allows and the
// further headers worth reporting.
func (t *textReport) http(info *HTTPInfo) {
	if info == nil {
		return
	}
	t.styledLine(portIndent, colour.Label, "HTTP")
	if info.Status != 0 {
		t.field(sectionIndent, "Status", strconv.Itoa(info.Status))
	}
	t.optional(sectionIndent, "Title", bounded(info.Title, textFieldLimit))
	t.optional(sectionIndent, "Server", bounded(info.Server, textFieldLimit))
	t.optional(sectionIndent, "Powered by", bounded(info.PoweredBy, textFieldLimit))
	t.optional(sectionIndent, "Content type", bounded(info.ContentType, textFieldLimit))
	t.optional(sectionIndent, "Generator", bounded(info.Generator, textFieldLimit))
	t.optional(sectionIndent, "Redirects to", bounded(info.Location, textFieldLimit))
	if items, omitted := boundedList(info.Methods, t.opts.listLimit(), textShortLimit); len(items) > 0 {
		t.list(sectionIndent, "Methods", items, omitted)
	}
	if rows := headerRows(info.Headers, t.opts.listLimit()); len(rows) > 0 {
		t.rows(sectionIndent, "Headers", rows)
	}
}

// headerRows returns response headers as "Name: value" rows in name order,
// with a last row saying how many were left out when limit cut the list.
func headerRows(headers map[string]string, limit int) []string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	omitted := 0
	if limit > 0 && len(names) > limit {
		omitted = len(names) - limit
		names = names[:limit]
	}
	rows := make([]string, 0, len(names)+1)
	for _, name := range names {
		rows = append(rows, bounded(name, textShortLimit*2)+": "+bounded(headers[name], textFieldLimit))
	}
	if omitted > 0 {
		rows = append(rows, fmt.Sprintf("and %d more", omitted))
	}
	return rows
}

// tls writes the TLS session and the server's certificate.
func (t *textReport) tls(info *tlsinfo.Info) {
	if info == nil {
		return
	}
	t.styledLine(portIndent, colour.Label, "TLS")
	t.optional(sectionIndent, "Protocol", joinNonEmpty(", ", bounded(info.Version, textShortLimit),
		labelled("cipher suite", info.CipherSuite), labelled("application protocol", info.ALPN)))
	t.field(sectionIndent, "Key exchange", keyExchangeText(info.KeyExchange))
	t.optional(sectionIndent, "JARM", bounded(info.JARM, textShortLimit))
	if info.Certificate != nil {
		t.certificate(*info.Certificate)
	}
}

// keyExchangeText names the negotiated key exchange group and says whether it
// is post-quantum.
func keyExchangeText(group string) string {
	switch {
	case group == "":
		return "no group (the handshake used RSA key transport)"
	case postQuantum(group):
		return bounded(group, textShortLimit) + " (post-quantum)"
	default:
		return bounded(group, textShortLimit) + " (not post-quantum)"
	}
}

// certificate writes the server certificate's identity, key and validity.
func (t *textReport) certificate(c tlsinfo.Certificate) {
	t.optional(sectionIndent, "Subject", bounded(c.Subject, textFieldLimit))
	issuer := bounded(c.Issuer, textFieldLimit)
	if c.SelfSigned {
		issuer = joinNonEmpty(" ", issuer, "(self-signed)")
	}
	t.optional(sectionIndent, "Issuer", issuer)
	if names, omitted := boundedList(c.DNSNames, t.opts.listLimit(), textFieldLimit); len(names) > 0 {
		t.list(sectionIndent, "Names", names, omitted)
	}
	key := bounded(c.KeyType, textShortLimit)
	if c.KeyBits > 0 {
		key = joinNonEmpty(", ", key, fmt.Sprintf("%d bits", c.KeyBits))
	}
	t.optional(sectionIndent, "Key", key)
	t.optional(sectionIndent, "Valid", t.validity(c))
}

// validity writes a certificate's validity period and how far its end is from
// the scan, or that it has expired.
func (t *textReport) validity(c tlsinfo.Certificate) string {
	return validityText(c, t.scanTime())
}

// validityText writes a certificate's validity period and how far its end
// is from now, the moment of the scan, or that it has expired. It returns
// "" for a certificate that states no period.
func validityText(c tlsinfo.Certificate, now time.Time) string {
	if c.NotBefore.IsZero() && c.NotAfter.IsZero() {
		return ""
	}
	period := c.NotBefore.Format(certificateDateLayout) + " to " + c.NotAfter.Format(certificateDateLayout)
	days, known := daysUntil(c.NotAfter, now)
	switch {
	case c.Expired && known && days < 0:
		return period + fmt.Sprintf(" (EXPIRED %d %s ago)", -days, plural(-days, "day", "days"))
	case c.Expired:
		return period + " (EXPIRED)"
	case known && days >= 0:
		return period + fmt.Sprintf(" (expires in %d %s)", days, plural(days, "day", "days"))
	default:
		return period
	}
}

// scanTime is the moment the report measures a certificate's remaining life
// from (see the function scanTime).
func (t *textReport) scanTime() time.Time {
	return scanTime(t.report)
}

// daysUntil returns the whole days from now to end (negative when end has
// passed) and whether now is known.
func daysUntil(end, now time.Time) (int, bool) {
	if now.IsZero() {
		return 0, false
	}
	return int(end.Sub(now).Hours() / hoursPerDay), true
}

// provenance writes where a port's result came from: why it is in its state,
// the database entry that matched and the answer behind the match. The reason
// is given on a line here when it says more than the state does (a filtered
// port the network reported unreachable, where the state alone implies no
// answer), unless the table already has a column for it; DetailFull gives it
// for every port, with the rest.
func (t *textReport) provenance(rec Record) {
	full := t.opts.Detail == DetailFull
	if rec.Reason != "" && !t.opts.Reasons && (full || rec.Reason != stateReason(t.report.Scan, rec.State, rec.Protocol)) {
		t.field(portIndent, "Reason", bounded(rec.Reason, textShortLimit))
	}
	if !full {
		return
	}
	fingerprint := bounded(rec.FingerprintID, textFieldLimit)
	if rec.Via != nil {
		fingerprint = joinNonEmpty("; ", fingerprint, labelled("front server", rec.Via.FingerprintID))
	}
	t.optional(portIndent, "Fingerprint", fingerprint)
	if rec.Evidence != nil && len(rec.Answers) == 0 {
		t.styledLine(portIndent, colour.Label, "Evidence (the service's own words, untrusted)")
		t.answer(answerGroup{Probes: []string{rec.Evidence.Probe}, Answer: *rec.Evidence})
	}
}
