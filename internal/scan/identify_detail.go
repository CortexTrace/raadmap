package scan

import (
	"strings"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/jarm"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/probe/httpmsg"
	"github.com/cortextrace/raadmap/internal/probe/sshmsg"
)

// This file runs the detail stage: once a port's answers show which
// protocol it speaks, RaadMap asks what else the service states about
// itself. Each question is one more request an ordinary client sends, on a
// connection of its own, counted against the connection rate and the
// port's time budget like every other probe.

// detail runs the detail probes that apply to what the port has said.
func (a *attempt) detail(t probe.Target) {
	a.detailSSH(t)
	a.detailSMB(t)
	a.detailHTTP(t)
	a.detailTLS(t)
	if a.out.Info == "" && a.out.Match != nil {
		a.out.Info = a.out.Match.Info
	}
}

// detailSSH describes an SSH port from its identification string and its
// key exchange initialisation. The greeting probe has usually read both on
// one connection (probe.SplitSSHGreeting); only a greeting received inside
// TLS, where that probe does not speak, needs the key exchange probe. If
// no key exchange message was read, the identification string alone still
// gives the protocol, software and comment.
func (a *attempt) detailSSH(t probe.Target) {
	greeting, ok := a.firstAnswer(probe.IDGreeting, isSSH)
	if !ok {
		return
	}
	kex, have := a.firstAnswer(probe.IDSSHKexInit, isSSH)
	if !have && greeting.TLS {
		over := t
		over.TLS = true
		kex.Data = a.send(a.contextFor(over, probe.SSHKexInit()), over, probe.SSHKexInit())
	}
	a.out.SSH, a.out.Info = sshInfo(greeting.Data, kex.Data)
	a.checkSSHReleases(kex.Data)
}

// checkSSHReleases compares the algorithms an SSH server offers with the
// release its identification string names, through the table of the
// releases each algorithm first appeared and was removed in. A real
// server's offer always fits its release; one that does not, and a server
// that stops after its identification string without a key exchange
// message, are signals the honeypot assessment weighs.
func (a *attempt) checkSSHReleases(kexAnswer []byte) {
	_, rest, ok := sshmsg.ParseIdentification(kexAnswer)
	if !ok {
		return
	}
	kex, err := sshmsg.ParseKexInit(rest)
	if err != nil {
		a.out.SSHNoKeyExchange = len(kexAnswer) > 0
		return
	}
	if m := a.out.Match; m != nil && m.Version != "" {
		a.out.SSHContradictions = kex.Contradictions(m.Product, m.Version)
	}
}

// detailSMB adds what an SMB server states beyond its dialect: the NTLM
// challenge it sends before any sign-in, which names the computer, its
// domain and the release of its operating system, and on Samba the
// software itself.
//
// On a port identified as SMB (445), the challenge is asked for with a
// detail probe of its own (probe.SMBNTLM). On a port identified from the
// NetBIOS session probe (139), that probe has already asked for it in the
// same session, so nothing more is sent: its answer is taken apart
// (probe.SplitNetBIOSSession), and its NEGOTIATE response and its challenge
// are read with the entries written for port 445, which gives port 139 the
// same dialect, signing and names. Either way the entries' details and
// operating system are added to the identification, and an entry that
// names a product, not just an SMB server, replaces the product the
// NEGOTIATE answer gave, whose dialect is kept in the extra information.
func (a *attempt) detailSMB(t probe.Target) {
	m := a.out.Match
	if m == nil || a.id.DB == nil {
		return
	}
	switch {
	case m.Service == serviceSMB:
		over := t
		if a.out.Evidence != nil {
			over.TLS = a.out.Evidence.TLS
		}
		answer := a.send(a.budget, over, probe.SMBNTLM())
		a.out.Match = withNTLM(*m, a.id.DB.MatchAll(probe.IDSMBNTLM, answer))
	case m.Service == serviceNetBIOSSession && a.out.Evidence != nil && a.out.Evidence.Probe == probe.IDNetBIOSSession:
		negotiate, challenge, ok := probe.SplitNetBIOSSession(a.out.Evidence.Data)
		if !ok {
			return
		}
		merged := withNegotiate(*m, a.id.DB.MatchAll(probe.IDSMBNegotiate, negotiate))
		a.out.Match = withNTLM(merged, a.id.DB.MatchAll(probe.IDSMBNTLM, challenge))
	}
}

// withNegotiate adds to m, an SMB server found through a NetBIOS session,
// what the best of matches, the entries that read its NEGOTIATE response,
// state: the message signing it asks for and, unless that entry is a
// generic one, the dialect it named in its product.
func withNegotiate(m fingerprint.Result, matches []fingerprint.Result) fingerprint.Result {
	if len(matches) == 0 {
		return m
	}
	negotiate := matches[0]
	m.Info = joinNonEmpty(infoSeparator, negotiate.Info, m.Info)
	if !negotiate.Generic && m.Product == productSMBServer {
		m.Product = negotiate.Product
	}
	return m
}

// withNTLM merges into m the best of matches, the entries that read an
// SMB server's NTLM challenge, and returns the result for the record. With
// no match, m is returned as it was.
func withNTLM(m fingerprint.Result, matches []fingerprint.Result) *fingerprint.Result {
	if len(matches) == 0 {
		return &m
	}
	extra := matches[0]
	merged := m
	merged.Info = joinNonEmpty(infoSeparator, m.Info, extra.Info)
	if merged.OS == "" {
		merged.OS = extra.OS
	}
	if extra.Product != "" && extra.Product != productSMBServer {
		dialect := ""
		if _, rest, ok := strings.Cut(m.Product, "("); ok {
			dialect = strings.TrimSuffix(rest, ")")
		}
		merged.ID, merged.Product, merged.Version = extra.ID, extra.Product, extra.Version
		merged.Info = joinNonEmpty(infoSeparator, dialect, merged.Info)
	}
	return &merged
}

// productSMBServer is the product an entry names when the answer shows an
// SMB server and not which software.
const productSMBServer = "SMB server"

// serviceSMB is the service name the database gives an SMB server, and
// serviceNetBIOSSession the one it gives file sharing over a NetBIOS
// session on port 139.
const (
	serviceSMB            = "smb"
	serviceNetBIOSSession = "netbios-ssn"
)

// joinNonEmpty joins the parts that are not empty.
func joinNonEmpty(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}

// isSSH reports whether an answer carries an SSH identification string.
func isSSH(data []byte) bool {
	_, _, ok := sshmsg.ParseIdentification(data)
	return ok
}

// detailHTTP describes a web port from its answer to GET /, the page that
// answer redirected to, and its answer to OPTIONS.
func (a *attempt) detailHTTP(t probe.Target) {
	root, ok := a.firstAnswer(probe.IDHTTPGet, probe.LooksLikeHTTP)
	if !ok {
		return
	}
	answer, ok := httpmsg.Parse(root.Data)
	if !ok {
		return
	}
	info := httpInfo(answer)
	if landing, ok := a.firstAnswer(probe.IDHTTPRedirect, probe.LooksLikeHTTP); ok && landing.TLS == root.TLS {
		addLandingPage(info, landing.Data)
	}
	over := t
	over.TLS = root.TLS
	addMethods(info, a.send(a.budget, over, probe.HTTPOptions()))
	a.out.HTTP = info
}

// detailTLS asks a TLS server which application protocol it prefers (see
// probe.Runner.RunALPN). The answer goes into the TLS details the first
// handshake produced.
func (a *attempt) detailTLS(t probe.Target) {
	if a.out.TLS == nil || !a.live() {
		return
	}
	if a.out.TLS.ALPN == "" {
		protocol, err := a.id.Runner.RunALPN(a.budget, t)
		a.noteBudget()
		if err == nil {
			a.out.TLS.ALPN = cleanValue(protocol, maxALPNRunes)
		}
	}
	a.detailJARM(t)
}

// detailJARM computes the TLS server's JARM fingerprint, keeps it in the
// TLS details, and weighs it against the entries written for
// fingerprint.ProbeJARM, which name the software some fingerprints belong
// to. It is weighed last, so that it names the port only where nothing
// the service said did better. A fingerprint of a server that never
// answered a client hello is not kept.
func (a *attempt) detailJARM(t probe.Target) {
	if a.out.TLS == nil || !a.live() {
		return
	}
	hash, err := a.id.Runner.JARM(a.budget, t)
	a.noteBudget()
	if err != nil || hash == "" || hash == jarm.Empty {
		return
	}
	a.out.TLS.JARM = hash
	if a.id.DB == nil {
		return
	}
	matches := a.id.DB.MatchAll(fingerprint.ProbeJARM, []byte(hash))
	if len(matches) == 0 || !Better(a.out.Match, matches[0]) {
		return
	}
	best := matches[0]
	a.out.Match = &best
	a.out.Evidence = &probe.Response{Probe: fingerprint.ProbeJARM, TLS: true, Data: []byte(hash)}
}

// maxALPNRunes bounds the reported application protocol name; RFC 7301
// s3.1 allows a protocol identifier up to 255 bytes.
const maxALPNRunes = 40

// firstAnswer returns the answer to probeID that passes accept, preferring
// one received inside TLS: when a port speaks TLS, what it says inside the
// session is what its clients see.
func (a *attempt) firstAnswer(probeID string, accept func([]byte) bool) (probe.Response, bool) {
	var plain *probe.Response
	for i := range a.out.Responses {
		r := &a.out.Responses[i]
		if r.Probe != probeID || !accept(r.Data) {
			continue
		}
		if r.TLS {
			return *r, true
		}
		if plain == nil {
			plain = r
		}
	}
	if plain == nil {
		return probe.Response{}, false
	}
	return *plain, true
}
