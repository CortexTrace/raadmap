package output

import (
	"sort"
	"time"

	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// This file fills RaadMap's own elements of the XML report (xml_detail.go)
// from a Record.

// xmlPortDetailOf builds the element that carries what a Record holds beyond
// the common layout.
func xmlPortDetailOf(rec Record) xmlPortDetail {
	detail := xmlPortDetail{
		Service:           safeText(rec.Service),
		ServiceGuess:      safeText(rec.ServiceGuess),
		Info:              safeText(rec.Info),
		Reason:            safeText(rec.Reason),
		FingerprintID:     safeText(rec.FingerprintID),
		StoppedOnBudget:   rec.StoppedOnBudget,
		KeptToOwnProtocol: rec.KeptToOwnProtocol,
		SSH:               xmlSSHOf(rec.SSH),
		HTTP:              xmlHTTPOf(rec.HTTP),
		TLS:               xmlTLSOf(rec.TLS),
		CPE:               named(rec.CPE),

		VulnerabilitiesMatched: rec.VulnerabilitiesMatched,
		VulnerabilitiesScoped:  rec.VulnerabilitiesScoped,
		Conditional:            rec.Conditional,
		RuledOutTotal:          rec.ruledOutTotal(),
		RuledOutKnownExploited: rec.ruledOutCount(),
	}
	if rec.Via != nil {
		detail.Via = &xmlVia{
			Product:       safeText(rec.Via.Product),
			Version:       safeText(rec.Via.Version),
			FingerprintID: safeText(rec.Via.FingerprintID),
		}
	}
	// In reporting order (MoreUrgent), whatever order the record holds.
	for _, v := range Sorted(rec.Vulnerabilities) {
		detail.Vulnerabilities = append(detail.Vulnerabilities, xmlVulnerabilityOf(v))
	}
	for _, r := range SortedRuledOut(rec.RuledOut) {
		detail.RuledOut = append(detail.RuledOut, xmlRuledOutOf(r))
	}
	if rec.Evidence != nil {
		evidence := xmlEvidenceOf(*rec.Evidence)
		detail.Evidence = &evidence
	}
	for _, answer := range rec.Answers {
		detail.Answers = append(detail.Answers, xmlEvidenceOf(answer))
	}
	return detail
}

// xmlSSHOf converts an SSHInfo, marking each post-quantum key exchange.
func xmlSSHOf(info *SSHInfo) *xmlSSH {
	if info == nil {
		return nil
	}
	ssh := &xmlSSH{
		Protocol:        safeText(info.Protocol),
		Software:        safeText(info.Software),
		Comment:         safeText(info.Comment),
		Distribution:    safeText(info.Distribution),
		PackageRevision: safeText(info.PackageRevision),
		HostKeys:        named(info.HostKeys),
		Ciphers:         named(info.Ciphers),
		MACs:            named(info.MACs),
		Compression:     named(info.Compression),
	}
	for _, name := range info.KeyExchange {
		ssh.KeyExchange = append(ssh.KeyExchange, xmlKeyExchange{Name: safeText(name), PostQuantum: postQuantum(name)})
	}
	return ssh
}

// xmlHTTPOf converts an HTTPInfo, with its headers in name order.
func xmlHTTPOf(info *HTTPInfo) *xmlHTTP {
	if info == nil {
		return nil
	}
	http := &xmlHTTP{
		Status:      info.Status,
		Title:       safeText(info.Title),
		Server:      safeText(info.Server),
		PoweredBy:   safeText(info.PoweredBy),
		ContentType: safeText(info.ContentType),
		Generator:   safeText(info.Generator),
		Location:    safeText(info.Location),
		Methods:     named(info.Methods),
	}
	names := make([]string, 0, len(info.Headers))
	for name := range info.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		http.Headers = append(http.Headers, xmlHeader{Name: safeText(name), Value: safeText(info.Headers[name])})
	}
	return http
}

// xmlTLSOf converts the TLS session of a port and its certificate.
func xmlTLSOf(info *tlsinfo.Info) *xmlTLS {
	if info == nil {
		return nil
	}
	tls := &xmlTLS{
		Version:     safeText(info.Version),
		CipherSuite: safeText(info.CipherSuite),
		KeyExchange: safeText(info.KeyExchange),
		PostQuantum: postQuantum(info.KeyExchange),
		ALPN:        safeText(info.ALPN),
		JARM:        safeText(info.JARM),
	}
	if c := info.Certificate; c != nil {
		tls.Certificate = &xmlCertificate{
			Subject:    safeText(c.Subject),
			Issuer:     safeText(c.Issuer),
			KeyType:    safeText(c.KeyType),
			KeyBits:    c.KeyBits,
			NotBefore:  safeText(c.NotBefore.UTC().Format(time.RFC3339)),
			NotAfter:   safeText(c.NotAfter.UTC().Format(time.RFC3339)),
			Expired:    c.Expired,
			SelfSigned: c.SelfSigned,
			DNSNames:   named(c.DNSNames),
		}
	}
	return tls
}

// xmlVulnerabilityOf converts a Vulnerability.
func xmlVulnerabilityOf(v Vulnerability) xmlVulnerability {
	return xmlVulnerability{
		ID:             safeText(v.ID),
		Severity:       safeText(v.Severity),
		Score:          v.Score,
		KnownExploited: v.KnownExploited,
		Likelihood:     v.Likelihood,
		Match:          safeText(v.Match),
		Confirmed:      v.Confirmed,
		Published:      safeText(v.Published),
		Summary:        safeText(v.Summary),
		Product:        safeText(v.Product),
		Scope:          safeText(v.Scope),
		Condition:      safeText(v.Condition),
	}
}

// xmlRuledOutOf converts a RuledOut.
func xmlRuledOutOf(r RuledOut) xmlRuledOut {
	return xmlRuledOut{
		ID:             safeText(r.ID),
		Severity:       safeText(r.Severity),
		Score:          r.Score,
		KnownExploited: r.KnownExploited,
		Likelihood:     r.Likelihood,
		Published:      safeText(r.Published),
		Summary:        safeText(r.Summary),
		Product:        safeText(r.Product),
		Scope:          safeText(r.Scope),
		Condition:      safeText(r.Condition),
		RuledOutBy:     safeText(r.RuledOutBy),
	}
}

// xmlEvidenceOf converts a quoted answer.
func xmlEvidenceOf(e Evidence) xmlEvidence {
	return xmlEvidence{
		Label:     safeText(e.Label),
		Probe:     safeText(e.Probe),
		OverTLS:   e.OverTLS,
		Data:      quotedText(e.Data),
		Truncated: e.Truncated,
	}
}

// xmlCaveatsOf converts the caveats of a run; none stays none, so a run
// without a caveat has no such element.
func xmlCaveatsOf(caveats []Caveat) []xmlCaveat {
	var out []xmlCaveat
	for _, c := range caveats {
		out = append(out, xmlCaveat{
			Kind:       safeText(c.Kind),
			UnreadRows: c.UnreadRows,
			Reason:     safeText(c.Reason),
			Text:       safeText(c.Text),
		})
	}
	return out
}

// xmlNeighbourOf converts a Neighbour; nil stays nil, so an address with
// none has no element.
func xmlNeighbourOf(n *Neighbour) *xmlNeighbour {
	if n == nil {
		return nil
	}
	neighbour := &xmlNeighbour{
		HardwareAddress: safeText(n.HardwareAddress),
		AddressKind:     safeText(n.AddressKind),
		Vendor:          safeText(n.Vendor),
		Interface:       safeText(n.Interface),
		Maker:           safeText(n.Maker),
		Model:           safeText(n.Model),
		Workgroup:       safeText(n.Workgroup),
		Methods:         named(n.Methods),
		Services:        named(n.Services),
	}
	for _, name := range n.Names {
		neighbour.Names = append(neighbour.Names, xmlDeviceName{Name: safeText(name.Name), Source: safeText(name.Source)})
	}
	return neighbour
}
