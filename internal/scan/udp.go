package scan

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/honeypot"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/probe"
)

// This file is the UDP scan. A UDP port is asked with one datagram in the
// protocol its number suggests (internal/probe, udp.go) through an ordinary
// socket (udp_exchange.go), and falls into one of four states:
//
//   - open: the port answered.
//   - closed: the host reported that nothing listens on it.
//   - filtered: the network reported that it cannot be reached.
//   - open|filtered: nothing came back. The service may be there and have
//     nothing to say to the request, or a filter may have dropped it.
//
// Silence is the hard case, because a host that limits its ICMP errors is
// silent about closed ports too. udp_pace.go says how the scan reads such a
// limit from the replies and slows down to it.

// udpSilentListed is the most silent UDP ports of one host that are listed
// one by one without being asked for. A host that reports its closed ports
// and leaves a few ports silent has most likely a service on each of them,
// which is worth a line; a host silent on many is being filtered, and a
// count says that better than a list. The caller's switch for filtered
// ports lists every one whatever their number.
const udpSilentListed = 25

// udpAnswer is how one datagram exchange ended.
type udpAnswer struct {
	outcome
	// response is what the port answered, under the ID of the request that
	// drew it; its data may be empty. Set only for an open port.
	response probe.Response
}

// askUDP sends one request to a UDP port and classifies what came back.
// The caller has already taken a slot from the limiter and waited for the
// host's turn.
func (s *Scanner) askUDP(ctx context.Context, addr netip.Addr, port int, d probe.Datagram, timeout time.Duration) udpAnswer {
	to := netip.AddrPortFrom(addr, uint16(port))
	begun := time.Now()
	payload := d.Build(to)
	var data []byte
	err := errExcludedPort
	if !s.cfg.Excluded.Has(ports.UDP, port) {
		data, err = s.exchangeUDP(ctx, exchange{to: to, payload: payload, anyPort: d.AnyPort, timeout: timeout})
	}
	out := udpAnswer{outcome: classifyUDP(err, ctx.Err() != nil)}
	out.latency = time.Since(begun)
	if out.state == stateOpen && !out.aborted && !out.local {
		out.response = probe.Response{Probe: d.ID, Data: data}
	}
	s.traceDatagram(to, out, len(payload), err)
	return out
}

// traceDatagram writes the line of the packet trace for one datagram
// exchange of the UDP scan: the port, how much was sent and how the
// exchange ended. The datagram is the operating system's, so the line
// speaks of the exchange and not of the packets.
func (s *Scanner) traceDatagram(to netip.AddrPort, out udpAnswer, sent int, err error) {
	if s.cfg.PacketTrace == nil {
		return
	}
	switch {
	case out.aborted:
		s.trace("%s UDP %s: given up, the scan was stopped", traceDatagram, to)
	case out.local:
		s.trace("%s UDP %s: not sent by this machine: %v", traceDatagram, to, err)
	case out.state == stateOpen:
		s.trace("%s UDP %s: %d bytes sent, %d answered: %s (%s) after %s", traceDatagram, to, sent, len(out.response.Data),
			stateName(out.state), out.reason, out.latency.Round(time.Microsecond))
	default:
		s.trace("%s UDP %s: %d bytes sent: %s (%s) after %s", traceDatagram, to, sent,
			stateName(out.state), out.reason, out.latency.Round(time.Microsecond))
	}
}

// requestFor picks the request for one try of a UDP port, and gives its
// position among the requests written for the port. A port several
// requests are written for is sent the first on the first try and the next
// on each retry, so that a service deaf to one is asked with another. A
// try that repays a shortened wait sends the request it repays, and an
// off-port try the off-port request it was made for.
func requestFor(j job) (probe.Datagram, int) {
	if j.offPort {
		return probe.OffPortDatagrams()[j.request], j.request
	}
	list := probe.DatagramsFor(j.port)
	position := j.round % len(list)
	if j.repay {
		position = j.request
	}
	return list[position], position
}

// attemptUDP sends one datagram to a UDP port and acts on how it ended.
func (r *run) attemptUDP(j job) {
	h := j.host
	if !h.waitUDPTurn(r.ctx) {
		return
	}
	wait := r.s.waitFor(j)
	request, position := requestFor(j)
	sent := time.Now()
	res := r.s.askUDP(r.ctx, j.target.Addr, j.port, request, wait)
	res.wait = wait
	switch {
	case res.aborted:
		return
	case res.local:
		r.postponeLocal(j)
		return
	case res.unsent:
		r.s.logf(LogDebug, "%s port %d/udp: nothing was sent, so it is left untested", h.ip, j.port)
		r.abandon(j)
		return
	}
	if r.s.wants(LogDebug) {
		r.s.logf(LogDebug, "%s port %d/udp: %s (%s) after %s%s", h.ip, j.port, stateName(res.state), res.reason, res.latency.Round(time.Microsecond), r.s.waitNote(res.outcome, true))
	}
	if res.fromHost() {
		r.hostAnswered(j, res.outcome)
	}
	if j.offPort {
		r.settleOffPort(j, res)
		return
	}
	switch res.state {
	case stateOpen:
		r.settle(j, stateOpen, res.reason)
		r.foundUDP(j, res.response)
	case stateClosed, stateFiltered:
		// Either is an ICMP report. One that comes for a port silent on
		// an earlier try shows the reports are being held back, when it
		// came no later than that try waited (noteLateReport).
		h.noteICMPReport(j.index, j.round, res.latency)
		r.settle(j, res.state, res.reason)
	default:
		// Silence settles nothing yet: the port waits for the retries, and
		// is settled when the group ends (settleSilent).
		full := res.waitedFull(r.s.cfg.ConnectTimeout)
		h.noteSilence(j.index, position, full)
		h.noteSilentTry(j.index, full, sent, wait, r.s.udpRest)
		h.postpone(j.index)
	}
}

// settleOffPort acts on how an off-port try of a silent UDP port ended. An
// answer opens the port and an ICMP report settles it, as on any try;
// silence leaves it waiting for the next off-port request or, after the
// last, for settleSilent. The try is not one of the port's retries, so it
// teaches the pace nothing (udp_pace.go).
func (r *run) settleOffPort(j job, res udpAnswer) {
	switch res.state {
	case stateOpen:
		r.settle(j, stateOpen, res.reason)
		r.foundUDP(j, res.response)
	case stateClosed, stateFiltered:
		r.settle(j, res.state, res.reason)
	default:
		j.host.postpone(j.index)
	}
}

// foundUDP hands an open UDP port on: straight to its record when
// identification is off, to the identification queue otherwise, with the
// answer that found it open.
func (r *run) foundUDP(j job, first probe.Response) {
	r.s.logf(LogInfo, "Discovered open port %d/udp on %s", j.port, j.host.ip)
	if r.ident == nil {
		rec, _ := r.s.describeUDP(r.ctx, nil, j, first)
		r.emit(rec)
		return
	}
	r.idents.push(func(bool) identJob { return identJob{job: j, answer: &first} })
}

// identifyUDP names the service on one open UDP port and emits its record.
func (r *run) identifyUDP(ij identJob) {
	j := ij.job
	ctx, cancel := j.host.context(r.ctx)
	defer cancel()
	rec, hp := r.s.describeUDP(ctx, r.ident, j, *ij.answer)
	j.host.addOS(rec.OS)
	j.host.addHoneypotPort(hp)
	r.emit(rec)
}

// describeUDP identifies an open UDP port from the answer that found it
// open and builds its output record, with what the honeypot assessment
// reads of it. When that answer does not give a product with its version,
// further requests are sent (furtherRequests). Once an off-port request
// draws an answer in its own protocol, one a fingerprint of that protocol
// matches, the off-port requests of other protocols are dropped and the
// other requests of that protocol are sent instead. An answer that is not
// in the request's protocol, from a service that answers anything alike,
// changes nothing.
func (s *Scanner) describeUDP(ctx context.Context, ident *Identifier, j job, first probe.Response) (output.Record, honeypot.Port) {
	rec := output.Record{
		Host:     hostLabel(j.target),
		IP:       j.target.Addr.String(),
		Port:     j.port,
		Protocol: output.ProtocolUDP,
		State:    output.StateOpen,
		Service:  output.ServiceUnknown,
		Reason:   output.ReasonUDPResponse,
	}
	if ident == nil {
		rec.ServiceGuess = registeredUDPGuess(j.port)
		return rec, honeypotPort(rec, nil)
	}
	res := Identification{Port: j.port}
	ident.record(&res, first)
	queue := furtherRequests(j.port, first.Probe, ident.ProbeFragilePorts)
	// switched says the port has answered in one protocol, so the queue
	// holds that protocol's requests and is not changed again.
	switched := probe.OwnRequests(j.port)
	if !switched && ident.answersIn(first, datagramService(first.Probe)) {
		d, _ := probe.DatagramByID(first.Probe)
		queue, switched = probe.Companions(d), true
	}
	for i := 0; i < len(queue); i++ {
		if ctx.Err() != nil || (!ident.Exhaustive && complete(res.Match)) {
			break
		}
		answer, ok := s.followUp(ctx, j, queue[i])
		if !ok {
			continue
		}
		ident.record(&res, answer)
		if !switched && ident.answersIn(answer, queue[i].Service) {
			queue = append(queue[:i+1], probe.Companions(queue[i])...)
			switched = true
		}
	}
	if res.Match != nil {
		rec.Service = res.Match.Service
		rec.Product = res.Match.Product
		rec.Version = res.Match.Version
		rec.OS = res.Match.OS
		rec.FingerprintID = res.Match.ID
		res.Info = withSameServiceDetails(ident, &res)
	}
	res.fill(&rec)
	if rec.Service == output.ServiceUnknown {
		rec.ServiceGuess = registeredUDPGuess(j.port)
	}
	return rec, honeypotPort(rec, &res)
}

// furtherRequests lists the requests that may still teach something about
// an open UDP port once one has been answered. A port requests are written
// for is sent the others written for it. A port with none is sent the
// off-port requests that come after the answered one, all of them after
// the datagram with nothing in it, when offPortAllowed lets it;
// describeUDP narrows the list once one draws an answer in its protocol.
func furtherRequests(port int, answered string, probeFragile bool) []probe.Datagram {
	var out []probe.Datagram
	switch {
	case probe.OwnRequests(port):
		for _, d := range probe.DatagramsFor(port) {
			if d.ID != answered {
				out = append(out, d)
			}
		}
	case offPortAllowed(port, probeFragile):
		// The off-port requests are tried in order, so those before the
		// one that answered have been sent already.
		list := probe.OffPortDatagrams()
		after := slices.IndexFunc(list, func(d probe.Datagram) bool { return d.ID == answered })
		out = list[after+1:]
	}
	return out
}

// datagramService names the protocol the UDP request with the given ID speaks.
func datagramService(id string) string {
	d, _ := probe.DatagramByID(id)
	return d.Service
}

// offPortAllowed reports whether a UDP port may be sent the off-port
// requests: it has no request of its own, and it is not a fragile port
// (probe.FragileUDP) unless the caller lifted that rule.
func offPortAllowed(port int, probeFragile bool) bool {
	return !probe.OwnRequests(port) && (!probe.FragileUDP(port) || probeFragile)
}

// followUp sends one more request to an open UDP port, at the scan's rate
// and the host's pace, and returns the answer when there is one.
func (s *Scanner) followUp(ctx context.Context, j job, d probe.Datagram) (probe.Response, bool) {
	if s.limiter.wait(ctx) != nil || (j.host != nil && !j.host.waitUDPTurn(ctx)) {
		return probe.Response{}, false
	}
	res := s.askUDP(ctx, j.target.Addr, j.port, d, s.cfg.ProbeTimeout)
	if res.aborted || res.local || res.state != stateOpen {
		return probe.Response{}, false
	}
	return res.response, true
}

// registeredUDPGuess is the service a UDP port is registered for, where
// RaadMap's own list of UDP ports names one.
func registeredUDPGuess(port int) string {
	name, _ := ports.ServiceUDP(port)
	return name
}

// closeUDPRound ends a round of datagrams for each host and returns the
// hosts the round showed to be holding their ICMP errors back.
func (r *run) closeUDPRound(hosts []*hostState) []*hostState {
	if r.udpFrom == len(r.ports) {
		return nil
	}
	var throttled []*hostState
	limit := r.s.cfg.udpGapLimit()
	for _, h := range hosts {
		slowed, gap := h.endUDPRound(limit)
		if !slowed {
			continue
		}
		throttled = append(throttled, h)
		r.s.logf(LogDetail, "Host %s limits the errors it sends about closed UDP ports and protocols it does not speak: "+
			"datagrams and protocol probes to it are now %s apart", h.ip, gap)
	}
	return throttled
}

// retryThrottled tries again the silent UDP ports of the hosts that were
// seen holding their ICMP errors back, round after round for as long as a
// round turns some of them into closed ports, and at most udpExtraRounds
// times. The silent ports of every other host have had the retries the
// caller asked for and are left as they are.
func (r *run) retryThrottled(throttled []*hostState) {
	for extra := 1; extra <= udpExtraRounds && len(throttled) > 0 && r.ctx.Err() == nil; extra++ {
		var jobs []job
		for _, h := range throttled {
			for _, index := range h.takePending() {
				jobs = append(jobs, r.jobAt(h, index, r.s.cfg.MaxRetries+extra))
			}
		}
		if len(jobs) == 0 {
			return
		}
		slices.SortStableFunc(jobs, func(a, b job) int { return a.index - b.index })
		r.s.logf(LogInfo, "Trying again %d silent UDP port(s) and IP protocol(s) on %d host(s) that limit their error messages (extra round %d of at most %d)",
			len(jobs), len(throttled), extra, udpExtraRounds)
		r.pass(slices.Values(jobs))
		throttled = r.closeUDPRound(throttled)
	}
	for _, h := range throttled {
		r.s.logf(LogInfo, "Host %s was still reporting closed UDP ports or IP protocols late after %d extra rounds: some it reports %s may be closed",
			h.ip, udpExtraRounds, output.StateOpenFiltered)
	}
}

// askAfterRest gives the silent UDP ports and IP protocols of each host
// whose silence is not yet explained (hostState.unexplained) one more try,
// sent once the host has rested since its latest report, and returns
// throttled with the hosts that this try showed to be holding their ICMP
// errors back. Hosts already in throttled are left to retryThrottled.
//
// It is for a host whose tries the adaptive wait shortened. They end so
// soon that every try of a port may be over before a host that limits its
// errors has an error to spare, and its closed ports then stay silent on
// every try, the last of the whole timeout included, without one report
// ever coming late. After the rest the host has one to spare: a closed
// port among those tried is reported, late, and the host is recognised as
// limiting its errors, so that retryThrottled tries its ports again at a
// pace it keeps up with. One report is all the pause has to draw, so a
// host with many silent ports has a sample of them tried, spread over the
// list (udpRestSample). The try waits what the host's answers show is
// needed (job.rested), because a report held back comes as quickly as the
// host's others, and it settles nothing on its own: a port the try draws
// nothing from has either waited the whole timeout already, or, when the
// retry sample held it back after shortened tries alone, is still owed
// that wait, which run.repayShortWaits gives it before its silence is
// settled. A scan that asked for no retries is left as it is.
func (r *run) askAfterRest(live, throttled []*hostState) []*hostState {
	if r.s.cfg.MaxRetries == 0 || r.ctx.Err() != nil {
		return throttled
	}
	var asked []*hostState
	var jobs []job
	for _, h := range live {
		if slices.Contains(throttled, h) {
			continue
		}
		pending := h.takePending()
		if !h.unexplained(pending) {
			for _, index := range pending {
				h.postpone(index)
			}
			continue
		}
		asked = append(asked, h)
		h.restUDP(r.s.udpRest)
		for _, index := range spreadSample(pending, udpRestSample, h.postpone) {
			j := r.jobAt(h, index, r.s.cfg.MaxRetries)
			j.rested = true
			jobs = append(jobs, j)
		}
	}
	if len(jobs) == 0 {
		return throttled
	}
	slices.SortStableFunc(jobs, func(a, b job) int { return a.index - b.index })
	r.s.logf(LogInfo, "Trying again %d silent UDP port(s) and IP protocol(s) on %d host(s) after a pause, since their tries were shortened before their error messages could be counted on",
		len(jobs), len(asked))
	r.pass(slices.Values(jobs))
	return append(throttled, r.closeUDPRound(asked)...)
}

// spreadSample returns at most n of the ports at indices, spread evenly
// over the list, and hands each one it leaves out to skip.
func spreadSample(indices []int, n int, skip func(int)) []int {
	if len(indices) <= n {
		return indices
	}
	chosen := make([]int, 0, n)
	next := 0
	for i, index := range indices {
		if len(chosen) < n && i == next*len(indices)/n {
			chosen = append(chosen, index)
			next++
			continue
		}
		skip(index)
	}
	return chosen
}

// repayShortWaits gives a silent UDP port, before its silence is settled,
// one try that waits the whole ceiling with each request it drew nothing
// to on shortened waits alone. Only a port the retry sample held back can
// be owed such a try: every other port's last try of each request already
// waited the ceiling (Scanner.waitFor). A port owed several requests is
// sent them one pass after another, so that one answer settles it once.
func (r *run) repayShortWaits(live []*hostState) {
	for r.ctx.Err() == nil {
		var jobs []job
		for _, h := range live {
			for _, index := range h.takePending() {
				request, owed := h.owedRequest(index)
				if !owed {
					h.postpone(index)
					continue
				}
				j := r.jobAt(h, index, r.s.cfg.MaxRetries)
				j.full, j.repay, j.request = true, true, request
				jobs = append(jobs, j)
			}
		}
		if len(jobs) == 0 {
			return
		}
		slices.SortStableFunc(jobs, func(a, b job) int { return a.index - b.index })
		r.s.logf(LogInfo, "Trying again %d silent UDP port(s) that were waited for less than the whole timeout", len(jobs))
		r.pass(slices.Values(jobs))
	}
}

// askOffPort asks the silent UDP ports of each host, once their retries
// are over, with the off-port requests (probe.OffPortDatagrams), one
// request a pass, before their silence is settled. It runs only when
// services are being identified, and asks only a port offPortAllowed
// lets it. A port answers or is reported closed and leaves the list; a
// port silent to every request is settled open|filtered by settleSilent,
// as before.
//
// The cost is bounded by the rule that decides which silent ports are
// listed: a host with more than udpSilentListed silent UDP ports is being
// filtered, its silence says nothing of a service, and none of its ports
// is asked. Every try waits for its host's turn, as every datagram does
// (udp_pace.go), and the whole ceiling, as a port's last try does.
func (r *run) askOffPort(live []*hostState) {
	if r.ident == nil || r.ctx.Err() != nil {
		return
	}
	eligible := map[*hostState]map[int]bool{}
	for _, h := range live {
		silent := h.takePending()
		var udp []int
		for _, index := range silent {
			h.postpone(index)
			if j := r.jobAt(h, index, 0); j.udp && offPortAllowed(j.port, r.ident.ProbeFragilePorts) {
				udp = append(udp, index)
			}
		}
		if len(udp) == 0 {
			continue
		}
		if r.silentUDP(h, silent) > udpSilentListed {
			r.s.logf(LogDetail, "Host %s: more than %d UDP ports stayed silent, so they are not asked in other protocols: a filter is the likelier cause",
				h.ip, udpSilentListed)
			continue
		}
		eligible[h] = map[int]bool{}
		for _, index := range udp {
			eligible[h][index] = true
		}
	}
	for position, d := range probe.OffPortDatagrams() {
		var jobs []job
		for _, h := range live {
			for _, index := range h.takePending() {
				if !eligible[h][index] {
					h.postpone(index)
					continue
				}
				j := r.jobAt(h, index, 0)
				j.full, j.offPort, j.request = true, true, position
				jobs = append(jobs, j)
			}
		}
		if len(jobs) == 0 || r.ctx.Err() != nil {
			return
		}
		slices.SortStableFunc(jobs, func(a, b job) int { return a.index - b.index })
		r.s.logf(LogInfo, "Asking %d silent UDP port(s) with no request of their own in the %s protocol", len(jobs), d.Service)
		r.pass(slices.Values(jobs))
	}
}

// silentUDP counts the UDP ports among the silent ports at indices.
func (r *run) silentUDP(h *hostState, indices []int) int {
	n := 0
	for _, index := range indices {
		if r.jobAt(h, index, 0).udp {
			n++
		}
	}
	return n
}

// settleSilent settles the UDP ports and IP protocols that never drew an
// answer as open|filtered, once every retry has been made. A scan that was stopped
// leaves them untested instead: it did not finish asking.
//
// Such a port is listed when the caller asked to see filtered ports, and
// also, unasked, when the host reported closed ports and no more than
// udpSilentListed of its ports stayed silent: on a host that says which
// ports are closed, the few that say nothing are the ones worth a look. A
// caller who asked for open ports only (Config.OpenOnly) is shown none.
func (r *run) settleSilent(live []*hostState) {
	if r.ctx.Err() != nil {
		return
	}
	for _, h := range live {
		silent := h.takePending()
		telling := !r.s.cfg.OpenOnly && h.udpClosed() > 0 && len(silent) <= udpSilentListed
		listed := r.s.cfg.ReportFiltered || telling
		for _, index := range silent {
			j := r.jobAt(h, index, 0)
			if j.kind == kindProtocol {
				// A silent IP protocol is listed by the rule of a scan
				// that maps a filter (held.go), not by the one below.
				r.settle(j, r.silentState(j), output.ReasonNoAnswer)
				continue
			}
			if !j.udp {
				// A TCP port is never left pending past its last retry.
				continue
			}
			r.settle(j, stateOpenFiltered, output.ReasonNoAnswer)
			if listed {
				r.emitUnopened(j, stateOpenFiltered, output.ReasonNoAnswer)
			}
		}
	}
}

// AskUDPAs sends to one address every request written for the UDP port
// asPort and returns the answers, each under the ID of its request. A port
// with no request of its own is asked more widely than a scan asks it, to
// record everything the service says: the datagram with nothing in it,
// every off-port request, and the other requests of each protocol whose
// request drew an answer that a fingerprint of that protocol in fdb
// matches, as a scan requires (so, for example, the community reads of
// SNMP follow only an answer that is SNMP), each request once. The
// address may carry another port than asPort: a service observed in a
// container is reached through a loopback port the container's own port was
// published on. It is for the collector of observations (tools/observe),
// which records how a service answers; a scan asks through
// Scanner.RunPorts.
func AskUDPAs(ctx context.Context, to netip.AddrPort, asPort int, timeout time.Duration, fdb *fingerprint.DB) []probe.Response {
	var answers []probe.Response
	service := netip.AddrPortFrom(to.Addr(), uint16(asPort))
	queue := probe.DatagramsFor(asPort)
	if offPortAllowed(asPort, false) {
		queue = append(queue, probe.OffPortDatagrams()...)
	}
	asked := map[string]bool{}
	for i := 0; i < len(queue); i++ {
		d := queue[i]
		if asked[d.ID] {
			continue
		}
		asked[d.ID] = true
		data, err := systemExchange(ctx, exchange{to: to, payload: d.Build(service), anyPort: d.AnyPort, timeout: timeout})
		if err != nil {
			continue
		}
		answer := probe.Response{Probe: d.ID, Data: data}
		answers = append(answers, answer)
		judge := Identifier{DB: fdb}
		if !probe.OwnRequests(asPort) && judge.answersIn(answer, d.Service) {
			queue = append(queue, probe.Companions(d)...)
		}
	}
	return answers
}

// withSameServiceDetails returns the details of a UDP port's best match,
// with the details of any generic match of the same service among the
// port's other answers added after them. A port can answer two requests of
// one protocol, each stating different facts: a domain controller's LDAP
// ping gives its site and roles, and its root DSE the product. The root
// DSE's specific match names the port, and the ping's facts would be lost
// without this. Details of another service are never added, and a detail
// already present is not repeated.
func withSameServiceDetails(ident *Identifier, res *Identification) string {
	info := res.Match.Info
	if ident == nil || ident.DB == nil {
		return info
	}
	have := map[string]bool{}
	for _, part := range strings.Split(info, fingerprint.DetailSeparator) {
		have[part] = true
	}
	for _, resp := range res.Responses {
		if res.Evidence != nil && resp.Probe == res.Evidence.Probe {
			continue
		}
		for _, m := range ident.DB.MatchAll(resp.Probe, resp.Data) {
			if m.Service != res.Match.Service || !m.Generic || m.Info == "" {
				continue
			}
			for _, part := range strings.Split(m.Info, fingerprint.DetailSeparator) {
				if part != "" && !have[part] {
					have[part] = true
					if info != "" {
						info += fingerprint.DetailSeparator
					}
					info += part
				}
			}
			break
		}
	}
	return info
}
