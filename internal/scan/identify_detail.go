package scan

import (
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
	if a.out.TLS == nil || a.out.TLS.ALPN != "" || !a.live() {
		return
	}
	protocol, err := a.id.Runner.RunALPN(a.budget, t)
	a.noteBudget()
	if err == nil {
		a.out.TLS.ALPN = cleanValue(protocol, maxALPNRunes)
	}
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
