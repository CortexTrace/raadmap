package scan

import (
	"sync"
	"time"
)

// Pacer tuning. The pacer follows the idea behind TCP's own congestion
// control (RFC 5681): begin gently, speed up while nothing goes wrong, and
// halve the pace when the network starts losing what is sent.
const (
	// slowStartRate is the rate a scan begins at when it was asked for a
	// faster one. It is the default rate, which we consider gentle.
	slowStartRate = DefaultRate
	// epochMinAttempts, epochSpan and carefulSpan size an epoch: the batch of
	// connection attempts started under one rate and judged together. An
	// epoch holds at least epochMinAttempts attempts. While the rate is still
	// being ramped up it holds epochSpan of sending, so a clean network is
	// brought to full speed quickly. Once the pacer has had to slow down it
	// holds carefulSpan instead: hosts that limit their answers usually
	// count them per second, and an epoch shorter than that would see only
	// the answered start, or only the silent end, of each second.
	epochMinAttempts = 16
	epochSpan        = 100 * time.Millisecond
	carefulSpan      = time.Second
	// excessShare and minExcess decide when an epoch is suspect: its
	// unanswered attempts exceed what the baseline predicts by this share of
	// the epoch and by at least this many attempts.
	excessShare = 0.05
	minExcess   = 3
	// improveMargin is how far the unanswered share must fall after a
	// slow-down for the slow-down to count as having helped.
	improveMargin = 0.025
	// noHelpLimit is how many slow-downs in a row may change nothing before
	// the silence is taken for filtering, which no pace can cure.
	noHelpLimit = 2
	// rampFactor multiplies the rate after each clean epoch while ramping;
	// climbFactor does so after a slow-down, until the rate is back where
	// the trouble was seen and proves clean there.
	rampFactor  = 2.0
	climbFactor = 1.2
	// backoffFactor multiplies the rate when an epoch is suspect.
	backoffFactor = 0.5
	// baselineWeight is the weight of the newest clean epoch in the baseline.
	baselineWeight = 0.2
)

// signal is what one finished attempt tells the pacer about the pace.
type signal int

const (
	// signalAnswered is an attempt that drew a reply, from the host or
	// from the network, or that was never really made: no sign of a
	// network that cannot keep up.
	signalAnswered signal = iota
	// signalDropped is an attempt that waited the whole timeout and drew
	// nothing. It is the silence the pacer weighs as possible congestion.
	signalDropped
	// signalNeutral is an attempt that drew nothing on a shortened wait.
	// It may only have stopped listening before a slow answer came, so it
	// counts neither way: it neither speeds the pace up nor slows it down.
	signalNeutral
)

// epoch is a batch of connection attempts started under one rate.
type epoch struct {
	// gen is the pacer generation the epoch was started under, and rate the
	// rate in force then.
	gen  uint64
	rate float64
	// started, resolved and unanswered count its attempts; neutral counts
	// those that ended with signalNeutral and are left out of its share.
	started, resolved, unanswered, neutral int
	// sealed means no further attempt joins the epoch.
	sealed bool
	// careful means the epoch spans carefulSpan, so its unanswered share
	// can be compared with another careful epoch's.
	careful bool
}

// pacer chooses the rate the limiter runs at. It never exceeds the ceiling
// the operator set and never falls below the floor.
//
// The signal it reads is the share of attempts that got no answer in the
// whole timeout; an attempt given up sooner, on the adaptive wait, is left
// out of the count (signalNeutral). Silence
// has two causes that look the same at first: a filter that drops packets,
// which is normal and no reason to slow down, and a network or host that
// cannot keep up, which is. The pacer tells them apart by experiment: when
// the unanswered share rises above what it has seen so far, it halves the
// rate. If the share then falls, the cause was the pace and the lower rate
// stays; if slowing down twice changes nothing, the cause is filtering, the
// new share becomes the baseline and the earlier rate is restored.
//
// Epochs are judged in the order they were started, and an epoch waits for
// its last attempt to finish. So while attempts are going unanswered the
// rate cannot be raised faster than their timeouts run out: the pacer never
// speeds up on the strength of answers while older silence is still
// unexplained.
type pacer struct {
	mu  sync.Mutex
	lim *limiter
	// floor and ceiling bound the rate, in connections per second.
	floor, ceiling float64
	// rate is the current rate.
	rate float64
	// gen changes with every change of rate, so an epoch started under an
	// older rate is never mistaken for news about the present one. lowerGen
	// is the generation of the latest slow-down: epochs older than that
	// only repeat what the slow-down already answered.
	gen, lowerGen uint64
	// cur is the epoch new attempts join; sealed holds the full epochs
	// waiting to be judged, oldest first.
	cur    *epoch
	sealed []*epoch
	// baseline is the unanswered share seen while the pace was not suspect.
	baseline     float64
	haveBaseline bool
	// ramping is true while the rate is being doubled: from the start until
	// the first slow-down, and again once the rate at which the latest run
	// of slow-downs began has since proved clean. troubleRate is that rate;
	// zero when there is none.
	ramping     bool
	troubleRate float64
	// probing is true while a slow-down is being tested; probeFrom and
	// probeRamping are the rate and the ramping flag before the first
	// slow-down of the test. probeShare is the unanswered share that caused
	// the latest slow-down, usable for comparison only when comparable is
	// set, and noHelp counts slow-downs that changed nothing.
	probing      bool
	probeFrom    float64
	probeRamping bool
	probeShare   float64
	comparable   bool
	noHelp       int
	// logf reports changes of rate.
	logf func(level int, format string, args ...any)
}

// newPacer returns a pacer for a rate ceiling and floor, and sets the
// limiter to the starting rate.
func newPacer(lim *limiter, floor, ceiling int, logf func(int, string, ...any)) *pacer {
	p := &pacer{lim: lim, floor: float64(max(floor, 1)), ceiling: float64(ceiling), logf: logf}
	p.floor = min(p.floor, p.ceiling)
	p.rate = min(p.ceiling, max(p.floor, slowStartRate))
	p.ramping = p.rate < p.ceiling
	p.cur = &epoch{rate: p.rate}
	lim.setRate(p.rate)
	return p
}

// current returns the rate in force.
func (p *pacer) current() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rate
}

// begin records the start of a connection attempt and returns the epoch it
// belongs to, which the caller hands back to end.
func (p *pacer) begin() *epoch {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.cur
	e.started++
	if e.started >= p.quantum() {
		e.sealed, e.careful = true, !p.ramping
		p.sealed = append(p.sealed, e)
		p.cur = &epoch{gen: p.gen, rate: p.rate}
	}
	return e
}

// quantum is the number of attempts in one epoch at the current rate.
func (p *pacer) quantum() int {
	span := carefulSpan
	if p.ramping {
		span = epochSpan
	}
	return max(epochMinAttempts, int(p.rate*span.Seconds()))
}

// end records how an attempt finished (see signal). Every sealed epoch
// whose attempts have all finished, and which no unfinished epoch precedes,
// is then judged.
func (p *pacer) end(e *epoch, sig signal) {
	p.mu.Lock()
	e.resolved++
	switch sig {
	case signalDropped:
		e.unanswered++
	case signalNeutral:
		e.neutral++
	}
	note := ""
	for len(p.sealed) > 0 && p.sealed[0].resolved == p.sealed[0].started {
		head := p.sealed[0]
		p.sealed[0] = nil
		p.sealed = p.sealed[1:]
		if n := p.judge(head); n != "" {
			note = n
		}
	}
	rate := p.rate
	p.mu.Unlock()
	p.report(note, rate)
}

// localFailure records that this machine could not make a connection (out
// of sockets or local ports). That is never the target's doing, so the rate
// is halved at once, at most once per generation and never below the
// starting rate: the shortage is cured by waiting (see run.pass), and a
// scan slowed to a crawl would take long to recover for no gain.
func (p *pacer) localFailure(e *epoch) {
	p.mu.Lock()
	note := ""
	if e.gen == p.gen && p.rate > slowStartRate {
		if p.troubleRate == 0 {
			p.troubleRate = p.rate
		}
		if p.lower(max(p.rate, 2*slowStartRate)) {
			note = "this machine ran short of sockets or local ports"
		}
	}
	rate := p.rate
	p.mu.Unlock()
	p.report(note, rate)
}

// report logs a change of rate.
func (p *pacer) report(note string, rate float64) {
	if note != "" {
		p.logf(LogDetail, "Rate now %.0f connections a second: %s", rate, note)
	}
}

// judge reads one finished epoch and adjusts the rate. It returns a note
// for the log when the rate changed. The caller holds the lock.
//
// Only the attempts that said something about the pace are counted: an
// epoch whose every attempt was neutral is passed over, and one that was
// partly neutral moves the baseline in proportion to the attempts that
// counted.
func (p *pacer) judge(e *epoch) string {
	counted := e.started - e.neutral
	if e.gen < p.lowerGen || counted == 0 {
		return ""
	}
	current := e.gen == p.gen
	share := float64(e.unanswered) / float64(counted)
	if !p.haveBaseline {
		p.baseline, p.haveBaseline = share, true
		return p.climbIf(current)
	}
	excess := float64(e.unanswered) - p.baseline*float64(counted)
	if excess < max(minExcess, excessShare*float64(counted)) {
		weight := baselineWeight * float64(counted) / float64(e.started)
		p.baseline += weight * (share - p.baseline)
		if current {
			p.probing, p.noHelp = false, 0
			p.clearAlarm()
		}
		return p.climbIf(current)
	}
	return p.suspect(e, share)
}

// suspect handles an epoch with more silence than the baseline explains:
// it slows down, unless earlier slow-downs have shown that slowing down
// does not help.
func (p *pacer) suspect(e *epoch, share float64) string {
	if p.probing && p.comparable && e.careful {
		if share > p.probeShare-improveMargin {
			p.noHelp++
		} else {
			p.noHelp = 0
		}
		if p.noHelp >= noHelpLimit {
			return p.acceptAsFiltering(share)
		}
	}
	seenAt := min(p.rate, e.rate)
	if !p.probing {
		p.probing, p.probeFrom, p.probeRamping, p.noHelp = true, p.rate, p.ramping, 0
		p.troubleRate = seenAt
	}
	p.probeShare, p.comparable = share, e.careful
	if p.lower(seenAt) {
		return "more connections than before went unanswered"
	}
	return ""
}

// acceptAsFiltering ends a test that showed slowing down does not help: the
// silence is taken as the new normal and the earlier rate is restored.
func (p *pacer) acceptAsFiltering(share float64) string {
	p.baseline = share
	p.probing, p.noHelp = false, 0
	p.ramping, p.troubleRate = p.probeRamping, 0
	if p.set(p.probeFrom) {
		return "slowing down changed nothing, so the silence is filtering"
	}
	return ""
}

// clearAlarm resumes ramping once a clean epoch has been sent at the rate
// that caused the last slow-down: the silence seen there has not come back,
// so it was not the pace that caused it.
func (p *pacer) clearAlarm() {
	if p.troubleRate > 0 && p.rate >= p.troubleRate {
		p.ramping, p.troubleRate = true, 0
	}
}

// climbIf raises the rate after a clean epoch, provided the epoch was sent
// at the current rate, and returns a note when the rate changed.
func (p *pacer) climbIf(current bool) string {
	if !current {
		return ""
	}
	factor := climbFactor
	if p.ramping {
		factor = rampFactor
	}
	if p.set(min(p.ceiling, max(p.rate*factor, p.rate+1))) {
		return "connections are being answered as before"
	}
	return ""
}

// lower halves the rate from, down to the floor, and reports whether the
// rate changed. Epochs started before now say nothing further.
func (p *pacer) lower(from float64) bool {
	p.ramping = false
	changed := p.set(max(p.floor, from*backoffFactor))
	p.lowerGen = p.gen
	return changed
}

// set applies a new rate and reports whether it differs from the old one.
func (p *pacer) set(rate float64) bool {
	if rate == p.rate {
		return false
	}
	p.rate = rate
	p.gen++
	p.cur = &epoch{gen: p.gen, rate: rate}
	p.lim.setRate(rate)
	return true
}
