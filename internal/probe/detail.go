package probe

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
	"github.com/cortextrace/raadmap/internal/probe/sshmsg"
)

// Detail probes. Once a port's protocol is known, these draw out what the
// service states about itself beyond its product and version. Each is
// still only what an ordinary client of the protocol sends when it
// connects, and each stops before any sign-in.

// Identifiers of the detail probes.
const (
	// IDSSHKexInit reads an SSH server's key exchange initialisation.
	IDSSHKexInit = "ssh-kexinit"
	// IDHTTPOptions asks a web server which methods it allows.
	IDHTTPOptions = "http-options"
	// IDHTTPRedirect fetches the page GET / redirected to.
	IDHTTPRedirect = "http-get-redirect"
)

// serviceSSH is the protocol name of the SSH detail probe.
const serviceSSH = "ssh"

// sshClientIdentification is the identification string RaadMap sends
// (RFC 4253 s4.2). It names RaadMap honestly, as the HTTP User-Agent
// does. The software version field may not contain a minus sign, so the
// release version's are written as underscores.
var sshClientIdentification = "SSH-2.0-RaadMap_" + strings.ReplaceAll(Version, "-", "_") + "\r\n"

// sshKexInit opens an SSH connection the way every client does: it sends
// its own identification string and reads the server's identification
// string and the key exchange initialisation message that follows it
// (RFC 4253 s4.2 and s7.1). That message lists the algorithms the server
// offers. RaadMap then closes the connection: it never sends a key
// exchange message of its own, so no keys are agreed and no sign-in is
// ever reached.
var sshKexInit = Probe{
	ID:      IDSSHKexInit,
	Service: serviceSSH,
	Spec:    "RFC 4253 s4.2 (identification string) and s7.1 (SSH_MSG_KEXINIT); the connection is closed before any key exchange",
	Ports:   []int{portSSH},
	exchange: func(s *session) []byte {
		if !s.send([]byte(sshClientIdentification)) {
			return nil
		}
		return s.readUntil(s.cfg.Timeout, sshAnswerComplete)
	},
}

// portSSH is the IANA port for SSH.
const portSSH = 22

// continueSSH carries on a conversation the server opened. first is what
// the server said first; when it is an SSH identification string with no
// packet after it yet, RaadMap sends its own identification string and
// reads the server's key exchange initialisation, exactly as the
// ssh-kexinit probe does, and returns everything the server sent. Anything
// else is returned as it is, and nothing is sent.
func (s *session) continueSSH(first []byte) []byte {
	if _, _, isSSH := sshmsg.ParseIdentification(first); !isSSH || sshAnswerComplete(first) {
		return first
	}
	if !s.send([]byte(sshClientIdentification)) {
		return first
	}
	more := s.readUntil(s.cfg.Timeout, func(more []byte) bool {
		return sshAnswerComplete(slices.Concat(first, more))
	})
	return capBytes(slices.Concat(first, more))
}

// SplitSSHGreeting separates a greeting that continueSSH extended into the
// two answers it holds: the greeting proper (everything up to the end of
// the identification string), which is what the database's greeting
// entries are written against, and the whole exchange under the
// ssh-kexinit probe's name. Any other answer is returned unchanged.
func SplitSSHGreeting(r Response) []Response {
	if r.Probe != IDGreeting {
		return []Response{r}
	}
	_, rest, ok := sshmsg.ParseIdentification(r.Data)
	if !ok || len(rest) == 0 {
		return []Response{r}
	}
	return []Response{
		{Probe: IDGreeting, TLS: r.TLS, Data: r.Data[:len(r.Data)-len(rest)]},
		{Probe: IDSSHKexInit, TLS: r.TLS, Data: r.Data},
	}
}

// sshAnswerComplete reports whether data holds the server's identification
// string and one whole binary packet after it, which is all the probe
// waits for.
func sshAnswerComplete(data []byte) bool {
	_, rest, ok := sshmsg.ParseIdentification(data)
	return ok && sshmsg.PacketComplete(rest)
}

// httpOptions asks which request methods the server allows for its root
// (RFC 9110 s9.3.7). OPTIONS is a safe method: it asks about the server
// and changes nothing.
var httpOptions = Probe{
	ID:      IDHTTPOptions,
	Service: serviceHTTP,
	Spec:    "RFC 9110 s9.3.7 (OPTIONS) and s10.2.1 (Allow)",
	exchange: func(s *session) []byte {
		return s.httpRequest(methodOptions, rootPath)
	},
}

// HTTP request methods RaadMap sends. Both are safe methods (RFC 9110
// s9.2.1): they ask for information and change nothing on the server.
const (
	methodGet     = "GET"
	methodOptions = "OPTIONS"
)

// SSHKexInit returns the probe that reads an SSH server's algorithm lists.
func SSHKexInit() Probe { return sshKexInit }

// HTTPOptions returns the probe that asks a web server for its methods.
func HTTPOptions() Probe { return httpOptions }

// HTTPRedirect returns a probe that sends GET for path, the place the
// answer to GET / redirected to. Build path with RedirectPath, which
// accepts only a redirection that stays on the port being scanned.
func HTTPRedirect(path string) Probe {
	return Probe{
		ID:      IDHTTPRedirect,
		Service: serviceHTTP,
		Spec:    "RFC 9110 s15.4 (redirection) and s10.2.2 (Location); one GET for the same origin's Location, as a browser sends",
		exchange: func(s *session) []byte {
			return s.httpRequest(methodGet, path)
		},
	}
}

// httpRedirect is the catalogue entry for IDHTTPRedirect, so the database
// may hold fingerprints for the page a redirect leads to. Its path is
// decided for each port, by HTTPRedirect.
var httpRedirect = HTTPRedirect(rootPath)

// detailProbes are the probes that run after identification.
var detailProbes = []Probe{sshKexInit, httpOptions, httpRedirect, smbNTLM}

// SMBNTLM returns the probe that opens an SMB session as far as the
// server's NTLM challenge, which names the computer, its domain and the
// release of Windows.
func SMBNTLM() Probe { return smbNTLM }

// maxRedirectPathBytes bounds the request target RaadMap is willing to
// send on a server's say-so.
const maxRedirectPathBytes = 512

// URL schemes a redirection may name.
const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// RedirectPath decides whether RaadMap follows a redirection, and to
// where. location is the Location header of the answer to GET /; it is
// followed only when it stays on the same origin: a relative reference, or
// an absolute one whose scheme and authority are those of the port being
// scanned. The request target returned is the path and query only (never a
// fragment), at most maxRedirectPathBytes of visible US-ASCII. A
// redirection to another host, another port or another scheme is reported
// to the operator but never followed: RaadMap scans the targets it was
// given and nothing else.
func RedirectPath(location string, t Target) (path string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(location))
	if err != nil || u.Opaque != "" || u.User != nil {
		return "", false
	}
	if (u.Scheme != "" || u.Host != "") && !sameOrigin(u, t) {
		return "", false
	}
	path = u.EscapedPath()
	if !strings.HasPrefix(path, rootPath) {
		// A relative reference such as "login" resolves against the root.
		path = rootPath + path
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	if path == rootPath || !safetext.Token(path, maxRedirectPathBytes, "") {
		return "", false
	}
	return path, true
}

// sameOrigin reports whether an absolute or scheme-relative reference
// names the scheme, host and port of the port being scanned (the origin of
// RFC 6454 s4).
func sameOrigin(u *url.URL, t Target) bool {
	scheme, defaultPort := schemeHTTP, portHTTP
	if t.TLS {
		scheme, defaultPort = schemeHTTPS, portHTTPS
	}
	if u.Scheme != "" && !strings.EqualFold(u.Scheme, scheme) {
		return false
	}
	port := u.Port()
	if port == "" {
		port = strconv.Itoa(defaultPort)
	}
	scanned := url.URL{Host: t.HostHeader}
	return port == strconv.Itoa(t.Port) && strings.EqualFold(u.Hostname(), scanned.Hostname())
}

// portHTTPS is the IANA port for HTTP over TLS.
const portHTTPS = 443

// readUntil reads until complete reports the answer whole, the server
// closes, the wait expires, the session's context ends, or
// MaxResponseBytes arrive. Unlike readFor it does not stop when the server
// pauses, so an answer that arrives in two parts is read whole.
func (s *session) readUntil(wait time.Duration, complete func([]byte) bool) []byte {
	deadline := time.Now().Add(wait)
	var out []byte
	buf := make([]byte, readChunk)
	for len(out) < MaxResponseBytes && !complete(out) {
		_ = s.conn.SetReadDeadline(deadline)
		// See send: a context that ended before the deadline was set would
		// otherwise leave this read waiting for the full time.
		if s.ctx.Err() != nil {
			break
		}
		n, err := s.conn.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			break
		}
	}
	return capBytes(out)
}
