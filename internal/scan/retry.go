package scan

import (
	"slices"

	"github.com/cortextrace/raadmap/internal/output"
)

// retryPlan is one host's unanswered ports, split for a retry round.
type retryPlan struct {
	host *hostState
	// first holds the ports retried at once; rest holds those retried only
	// if one of the first answers.
	first, rest []int
}

// retry runs one retry round over the ports that gave no answer, and
// reports whether there was anything to retry.
//
// With a retry sample set, a round first retries only that many ports of
// each host. A host where one of them now answers lost packets the first
// time, so its remaining ports are retried too; a host where none answers
// is being filtered, and its remaining ports are settled as filtered
// without another attempt.
func (r *run) retry(live []*hostState, round int) bool {
	plans, total := r.planRetries(live)
	if total == 0 {
		return false
	}
	r.s.logf(LogInfo, "Trying again %d port(s) that gave no answer (retry %d of %d)", total, round, r.s.cfg.MaxRetries)
	r.pass(slices.Values(r.retryJobs(plans, round, false)))
	var later []retryPlan
	for _, p := range plans {
		if len(p.rest) == 0 {
			continue
		}
		if p.host.retriesAnswered() {
			later = append(later, p)
			continue
		}
		r.s.logf(LogDetail, "Host %s: none of %d retried port(s) answered, so its other %d silent port(s) are taken as filtered", p.host.ip, len(p.first), len(p.rest))
		for _, index := range p.rest {
			r.settle(job{target: p.host.target, port: r.ports[index], host: p.host, index: index}, stateFiltered, output.ReasonNoAnswer)
		}
	}
	r.pass(slices.Values(r.retryJobs(later, round, true)))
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
			p.first, p.rest = pending[:sample], pending[sample:]
		}
		plans = append(plans, p)
	}
	return plans, total
}

// retryJobs lists the attempts of a round, ordered by port so consecutive
// connections go to different hosts. rest selects the ports held back by
// the retry sample instead of those retried first.
func (r *run) retryJobs(plans []retryPlan, round int, rest bool) []job {
	var jobs []job
	for _, p := range plans {
		indices := p.first
		if rest {
			indices = p.rest
		}
		for _, index := range indices {
			jobs = append(jobs, job{target: p.host.target, port: r.ports[index], host: p.host, index: index, round: round})
		}
	}
	slices.SortStableFunc(jobs, func(a, b job) int { return a.index - b.index })
	return jobs
}
