package scan

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/probe/httpmsg"
	"github.com/cortextrace/raadmap/internal/tlsinfo"
)

// Default ports at which the HTTP Host header omits the port (RFC 9110 s7.2).
const (
	defaultHTTPPort  = 80
	defaultHTTPSPort = 443
)

// Identification is everything learnt about one open port.
type Identification struct {
	// Match is the winning fingerprint, if any.
	Match *fingerprint.Result
	// Via is the front server that answered GET / with its product only,
	// kept when an HTTP follow-up then named the application behind it
	// (for example a reverse proxy in front of Grafana). Nil otherwise.
	Via *fingerprint.Result
	// Evidence is the answer the match came from, or the first answer seen.
	Evidence *probe.Response
	// TLS is set when the port completed a TLS handshake.
	TLS *tlsinfo.Info
	// StoppedOnBudget reports that the per-port budget ran out before every
	// probe that could still have helped had run, so a missing or partial
	// identification may be the budget's doing rather than the service's.
	StoppedOnBudget bool
	// Responses holds every answer in the order received; the collector
	// stores them as observations.
	Responses []probe.Response
	// Port is the port that was identified, kept for the guess a record
	// carries when nothing it said could be identified.
	Port int
	// SSH and HTTP hold what the service states beyond product and
	// version (see identify_detail.go). Nil when the port speaks neither.
	SSH  *output.SSHInfo
	HTTP *output.HTTPInfo
	// Info is a short extra detail for the version column, for example
	// "protocol 2.0".
	Info string
}

// Identifier runs the probe sequence for one port.
type Identifier struct {
	// Runner sends the probes.
	Runner *probe.Runner
	// DB holds the fingerprints.
	DB *fingerprint.DB
	// Exhaustive runs every probe even after a specific match. The collector
	// uses it to record a service's full set of answers.
	Exhaustive bool
	// Budget caps the time one port's identification may take, counted from
	// its first probe. The greeting wait and every probe hinted for the port
	// number (for example the Redis probe on 6379, or GET / on 80) always
	// run in full, so they are never starved; every other probe and the TLS
	// handshake stop when the budget is spent. A port whose protected probes
	// alone take longer than the budget can therefore overrun it by that
	// much. Zero means no limit.
	Budget time.Duration
}

// ProbeTarget builds the probe target for an address, port and optional
// host name.
func ProbeTarget(ip string, port int, name string) probe.Target {
	address := net.JoinHostPort(ip, strconv.Itoa(port))
	host := name
	if host == "" {
		host = ip
	}
	hostHeader := net.JoinHostPort(host, strconv.Itoa(port))
	if port == defaultHTTPPort || port == defaultHTTPSPort {
		hostHeader = host
		if net.ParseIP(host) != nil && net.ParseIP(host).To4() == nil {
			hostHeader = "[" + host + "]"
		}
	}
	serverName := ""
	if name != "" && net.ParseIP(name) == nil {
		serverName = name
	}
	return probe.Target{Address: address, HostHeader: hostHeader, ServerName: serverName, Port: port}
}

// Identify probes one open port. The order is: wait for a greeting; the
// protocol probes whose usual port this is; a TLS handshake. When TLS
// succeeds every later probe runs inside a TLS session: the greeting, the
// hinted probes again, GET /, the HTTP follow-ups, then the remaining
// protocol probes. Otherwise the same sequence runs in plain text. It stops
// at the first match unless Exhaustive is set: once the protocol is known,
// probes written for other protocols cannot improve the answer. The one
// exception is HTTP: while the identification has no version (no match, a
// generic match, or a product named without its version) the HTTP
// follow-up probes may still sharpen it. See Identifier.Budget for how the
// time spent on one port is capped.
//
// Once the protocol is known, the detail probes ask what else the service
// states about itself: an SSH server's algorithm lists, a web server's
// methods, the application protocol a TLS server prefers. See
// identify_detail.go.
func (id *Identifier) Identify(ctx context.Context, t probe.Target) Identification {
	out := Identification{Port: t.Port}
	a := &attempt{id: id, out: &out, scan: ctx, budget: ctx}
	if id.Budget > 0 {
		var cancel context.CancelFunc
		a.budget, cancel = context.WithTimeout(ctx, id.Budget)
		defer cancel()
	}
	hinted, rest := splitByHint(probe.Protocol(), t.Port)
	a.run(t, probe.Greeting())
	for _, p := range hinted {
		a.run(t, p)
	}
	if !id.done(&out) && a.live() {
		if res, err := id.Runner.RunTLS(a.budget, t); err == nil {
			info := tlsinfo.FromState(res.State, time.Now())
			out.TLS = &info
			id.record(&out, res.Greeting)
			inner := t
			inner.TLS = true
			a.sequence(inner, hinted, rest)
		} else {
			// A handshake the budget cut short leaves the port unexplored.
			a.noteBudget()
		}
	}
	if out.TLS == nil || id.Exhaustive {
		a.sequence(t, nil, rest)
	}
	a.detail(t)
	if out.Evidence == nil {
		for i := range out.Responses {
			if len(out.Responses[i].Data) > 0 {
				out.Evidence = &out.Responses[i]
				break
			}
		}
	}
	return out
}

// attempt is one port's identification in progress. It holds the two
// contexts the probes run under: scan, which ends only when the whole scan
// stops, for the probes that are never starved; and budget, which also
// ends when the port's budget is spent, for everything else.
type attempt struct {
	id     *Identifier
	out    *Identification
	scan   context.Context
	budget context.Context
}

// sequence runs the hinted probes, GET /, the HTTP follow-ups when the port
// answered as HTTP, and the remaining protocol probes, all over the
// transport t describes.
func (a *attempt) sequence(t probe.Target, hinted, rest []probe.Probe) {
	for _, p := range hinted {
		a.run(t, p)
	}
	if root := a.run(t, probe.HTTPGet()); probe.LooksLikeHTTP(root) {
		a.followRedirect(t, root)
		followHinted, followRest := splitByHint(probe.HTTPFollowUps(), t.Port)
		for _, p := range append(followHinted, followRest...) {
			if !a.id.Exhaustive && (complete(a.out.Match) || !a.worthAsking(p)) {
				continue
			}
			a.send(a.contextFor(t, p), t, p)
		}
	}
	for _, p := range rest {
		a.run(t, p)
	}
}

// followRedirect fetches the page the answer to GET / redirected to, once
// and only when it is on the port being scanned (probe.RedirectPath). A
// great many applications answer GET / with a redirect to a sign-in page,
// and it is that page which carries the title and the headers that name
// the application.
func (a *attempt) followRedirect(t probe.Target, root []byte) {
	answer, ok := httpmsg.Parse(root)
	if !ok || !answer.IsRedirect() {
		return
	}
	path, ok := probe.RedirectPath(answer.Header(headerLocation), t)
	if !ok {
		return
	}
	a.send(a.budget, t, probe.HTTPRedirect(path))
}

// worthAsking reports whether an HTTP follow-up can still add to what is
// known. Until an answer has named the application, every follow-up is
// worth asking except the confirming ones, which ask about one named
// application. Once the application is named, only the follow-ups the
// database holds for that application can supply its version; the others
// would name some other product, so they are not sent.
func (a *attempt) worthAsking(p probe.Probe) bool {
	m := a.out.Match
	if m == nil || !m.Application || a.id.DB == nil {
		return !p.Confirming
	}
	return a.id.DB.ProbesNaming(m.Product)[p.ID]
}

// run sends one probe unless identification is already done, and returns
// the answer.
func (a *attempt) run(t probe.Target, p probe.Probe) []byte {
	if a.id.done(a.out) {
		return nil
	}
	return a.send(a.contextFor(t, p), t, p)
}

// contextFor picks the context a probe runs under. The greeting and any
// probe hinted for this port number are protected: they run under the scan
// context, so the budget never starves them. Every other probe runs under
// the budget.
func (a *attempt) contextFor(t probe.Target, p probe.Probe) context.Context {
	if p.ID == probe.IDGreeting || p.HintsPort(t.Port) {
		return a.scan
	}
	return a.budget
}

// send runs one probe under ctx and records the answer. A probe that the
// budget skipped or cut short marks the identification as stopped on its
// budget.
func (a *attempt) send(ctx context.Context, t probe.Target, p probe.Probe) []byte {
	if ctx.Err() != nil {
		a.noteBudget()
		return nil
	}
	resp, err := a.id.Runner.Run(ctx, t, p)
	if ctx == a.budget {
		// A protected probe that outlasts the budget is not cut short by it,
		// so only a budgeted probe can show the budget stopped something.
		a.noteBudget()
	}
	if err != nil {
		return nil
	}
	parts := probe.SplitSSHGreeting(resp)
	for _, part := range parts {
		a.id.record(a.out, part)
	}
	return parts[0].Data
}

// live reports whether budgeted probes may still run; when they may not
// because the budget is spent, it records that.
func (a *attempt) live() bool {
	if a.budget.Err() == nil {
		return true
	}
	a.noteBudget()
	return false
}

// noteBudget records that the budget has run out, unless the whole scan is
// stopping (an interrupted scan is not a budget decision).
func (a *attempt) noteBudget() {
	if a.budget.Err() != nil && a.scan.Err() == nil {
		a.out.StoppedOnBudget = true
	}
}

// done reports whether identification can stop.
func (id *Identifier) done(out *Identification) bool {
	return !id.Exhaustive && out.Match != nil
}

// record stores an answer and keeps the best match (see Better), together
// with the front server when the answer or an earlier one names one (see
// frontOf).
func (id *Identifier) record(out *Identification, resp probe.Response) {
	out.Responses = append(out.Responses, resp)
	if id.DB == nil {
		return
	}
	matches := id.DB.MatchAll(resp.Probe, resp.Data)
	if len(matches) == 0 || !Better(out.Match, matches[0]) {
		return
	}
	if front := frontOf(out, resp.Probe, matches); front != nil {
		out.Via = front
	}
	best := matches[0]
	out.Match = &best
	r := resp
	out.Evidence = &r
}

// frontOf returns the server that stands in front of the application the
// new best match names, or nil when there is none to record. matches are
// every entry the answer matched, best first. There are two ways to learn
// of a front server:
//
//   - the same answer names both: an application entry matched (say, on
//     the page title) and a specific server entry matched too (say, on the
//     Server header) with a different product;
//   - an earlier answer named it: the current match is a specific server
//     read from GET / without a version, and the candidate is an
//     application, or comes from an HTTP follow-up with a version, and
//     names a different product.
func frontOf(out *Identification, probeID string, matches []fingerprint.Result) *fingerprint.Result {
	candidate := matches[0]
	if candidate.Application {
		for i := range matches[1:] {
			m := matches[1+i]
			if !m.Application && !m.Generic && !strings.EqualFold(m.Product, candidate.Product) {
				return &m
			}
		}
	}
	cur := out.Match
	if cur == nil || cur.Generic || cur.Application || cur.Version != "" {
		return nil
	}
	if out.Evidence == nil || out.Evidence.Probe != probe.IDHTTPGet || strings.EqualFold(cur.Product, candidate.Product) {
		return nil
	}
	if candidate.Application || (probe.IsHTTPFollowUp(probeID) && candidate.Version != "") {
		front := *cur
		return &front
	}
	return nil
}

// Better reports whether candidate should replace current: any match beats
// none and a specific match beats a generic one. Between two specific
// matches of the same product, one with a version beats one without.
// Between different products, the application beats the server that
// carries it; otherwise one with a version beats one without, and the
// earlier match stands.
func Better(current *fingerprint.Result, candidate fingerprint.Result) bool {
	switch {
	case current == nil:
		return true
	case candidate.Generic:
		return false
	case current.Generic:
		return true
	case candidate.Application != current.Application && !strings.EqualFold(current.Product, candidate.Product):
		return candidate.Application
	default:
		return current.Version == "" && candidate.Version != ""
	}
}

// complete reports whether a match is specific and carries a version, so
// no HTTP follow-up can improve it.
func complete(m *fingerprint.Result) bool {
	return m != nil && !m.Generic && m.Version != ""
}

// splitByHint separates the probes whose usual port is port from the rest.
func splitByHint(probes []probe.Probe, port int) (hinted, rest []probe.Probe) {
	for _, p := range probes {
		if p.HintsPort(port) {
			hinted = append(hinted, p)
		} else {
			rest = append(rest, p)
		}
	}
	return hinted, rest
}
