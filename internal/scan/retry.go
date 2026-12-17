package scan

import (
	"slices"

	"github.com/cortextrace/raadmap/internal/output"
)

// retryPlan is one host's unanswered ports, split for a retry round.
type retryPlan struct {
	host *hostState
	// first holds the ports retried at once, and owed the TCP ports held
	// back by the retry sample whose every try was shortened: each is sent
	// its one try that waits the whole ceiling in the same pass as first.
	// rest holds the other ports held back, retried only if one of the
	// first answers.
	first, owed, rest []int
}

// retry runs one retry round over the ports that gave no answer, and
// reports whether there was anything to retry.
//
// With a retry sample set, a round first retries only that many ports of
// each host, each try waiting the whole ceiling, since the rest are judged
// by it. A host where one of them now answers lost packets the first time,
// so its remaining ports are retried too; a host where none answers is
// being filtered, and its remaining TCP ports are settled as filtered
// without being retried. A port is never settled on a shortened wait,
// though. A remaining TCP port whose every try was shortened is sent one
// try that waits the ceiling (see Scanner.waitFor), in the same pass as the
// sample, so that the round takes no longer than the sample's own wait;
// whatever the sample shows, that try is the port's try of the round. A
// remaining UDP port or IP protocol is settled when the group ends, after
// run.repayShortWaits.
func (r *run) retry(live []*hostState, round int) bool {
	plans, total := r.planRetries(live)
	if total == 0 {
		return false
	}
	r.s.logf(LogInfo, "Trying again %d port(s) that gave no answer (retry %d of %d)", total, round, r.s.cfg.MaxRetries)
	jobs := append(r.retryJobs(plans, round, sampledPorts), r.retryJobs(plans, round, owedPorts)...)
	slices.SortStableFunc(jobs, func(a, b job) int { return a.index - b.index })
	r.pass(slices.Values(jobs))
	var later []retryPlan
	for _, p := range plans {
		if len(p.rest) == 0 && len(p.owed) == 0 {
			continue
		}
		if p.host.retriesAnswered() {
			later = append(later, p)
			continue
		}
		var filtered, udp int
		for _, index := range p.rest {
			j := r.jobAt(p.host, index, round)
			if j.paced() {
				// Silence never settles a UDP port or an IP protocol
				// before the group ends.
				udp++
				p.host.postpone(index)
				continue
			}
			filtered++
			r.settle(j, r.silentState(j), output.ReasonNoAnswer)
		}
		// An owed port silent on its whole wait was kept for the retry
		// after this one (run.attempt); the sample shows the host is
		// filtering, so it is settled with the rest. One that answered is
		// settled already.
		for _, index := range p.owed {
			if p.host.unpostpone(index) {
				j := r.jobAt(p.host, index, round)
				r.settle(j, r.silentState(j), output.ReasonNoAnswer)
			}
		}
		r.s.logf(LogDetail, "Host %s: none of %d retried port(s) answered, so its other %d silent port(s) are not retried; "+
			"%d port(s) are taken as silent, %d port(s) never waited for the whole timeout had one try that did, "+
			"and %d UDP port(s) or IP protocol(s) are settled when the group ends", p.host.ip, len(p.first), len(p.rest), filtered, len(p.owed), udp)
	}
	if len(later) > 0 {
		r.pass(slices.Values(r.retryJobs(later, round, heldBackPorts)))
	}
	return true
}

// planRetries collects each host's unanswered ports and splits them by the
// retry sample.
func (r *run) planRetries(live []*hostState) (plans []retryPlan, total int) {
	sample := r.s.cfg.RetrySample
	for _, h := range live {
		pending := h.takePending()
		if len(pending) == 0 {
			continue
		}
		total += len(pending)
		p := retryPlan{host: h, first: pending}
		if sample > 0 && len(pending) > sample {
			p.first = pending[:sample]
			for _, index := range pending[sample:] {
				// A port whose wait adapts (TCP and SCTP) and whose every
				// try was shortened is owed a whole wait; a paced one (UDP,
				// an IP protocol) is settled when the group ends instead.
				if _, short := h.owedRequest(index); short && !r.jobAt(h, index, 0).paced() {
					p.owed = append(p.owed, index)
					continue
				}
				p.rest = append(p.rest, index)
			}
		}
		plans = append(plans, p)
	}
	return plans, total
}

// retryPorts picks which ports of a retry plan a list of attempts is for.
type retryPorts int

const (
	// sampledPorts are the ports retried first: the sample, or every
	// silent port when no sample applies.
	sampledPorts retryPorts = iota
	// owedPorts are the TCP and SCTP ports held back whose every try was
	// shortened.
	owedPorts
	// heldBackPorts are the other ports held back, retried when the sample
	// shows the host lost packets rather than filtered them.
	heldBackPorts
)

// retryJobs lists the attempts of a round for the ports of each plan that
// which picks, ordered by port so consecutive connections go to different
// hosts.
func (r *run) retryJobs(plans []retryPlan, round int, which retryPorts) []job {
	var jobs []job
	for _, p := range plans {
		indices := p.first
		switch which {
		case owedPorts:
			indices = p.owed
		case heldBackPorts:
			indices = p.rest
		}
		// The tries of a sample wait the ceiling: the rest of the host's
		// silent ports are judged by them. An owed try waits it because
		// the port has not yet been waited for that long.
		heldBack := len(p.rest)+len(p.owed) > 0
		for _, index := range indices {
			j := r.jobAt(p.host, index, round)
			switch which {
			case sampledPorts:
				j.full = heldBack
			case owedPorts:
				j.full, j.repay = true, true
			}
			jobs = append(jobs, j)
		}
	}
	slices.SortStableFunc(jobs, func(a, b job) int { return a.index - b.index })
	return jobs
}
