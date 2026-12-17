package scan

import (
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
)

// The adaptive wait follows the retransmission timer of TCP (RFC 6298
// section 2): a smoothed round-trip time and its variance are kept for each
// host from the answers it gives, and the time a port is waited for is the
// smoothed time plus four times the variance. RFC 6298 computes how long to
// wait before sending a segment again; a scan uses the same arithmetic for
// how long a port may stay silent before it is taken to give no answer.
const (
	// rttAlphaDivisor and rttBetaDivisor are the gains of RFC 6298 section
	// 2.3, written as divisors: alpha is 1/8 and beta is 1/4.
	rttAlphaDivisor = 8
	rttBetaDivisor  = 4
	// rttVarianceFactor is K of RFC 6298 section 2: the variance counts
	// four times.
	rttVarianceFactor = 4
	// rttClockGranularity is G of RFC 6298 section 2: the least the
	// variance term may add, the resolution a wait is kept to.
	rttClockGranularity = time.Millisecond
	// DefaultMinRTTTimeout is the least time an adaptive wait gives a port
	// when no floor was asked for. A wait much shorter than this would
	// take an answer delayed by an ordinary busy moment for silence.
	DefaultMinRTTTimeout = 100 * time.Millisecond
)

// rttEstimator keeps the smoothed round-trip time of one host and its
// variance, as RFC 6298 section 2 defines them.
type rttEstimator struct {
	// srtt is the smoothed round-trip time and rttvar its variance; both
	// are meaningful once samples is above zero.
	srtt, rttvar time.Duration
	// samples counts the round trips measured.
	samples int
}

// observe takes one measured round trip. The first sets the smoothed time
// to it and the variance to half of it (RFC 6298 section 2.2); every later
// one moves the variance by a quarter of its distance from the new sample
// and the smoothed time by an eighth (section 2.3), the variance first, as
// the section orders.
func (e *rttEstimator) observe(sample time.Duration) {
	if sample <= 0 {
		return
	}
	e.samples++
	if e.samples == 1 {
		e.srtt, e.rttvar = sample, sample/2
		return
	}
	distance := e.srtt - sample
	if distance < 0 {
		distance = -distance
	}
	e.rttvar += (distance - e.rttvar) / rttBetaDivisor
	e.srtt += (sample - e.srtt) / rttAlphaDivisor
}

// timeout returns how long a port of the host is waited for: initial
// before any round trip was measured, and afterwards the smoothed time plus
// the greater of the clock's granularity and four times the variance (RFC
// 6298 section 2.2 and 2.3), kept between floor and ceiling.
func (e *rttEstimator) timeout(initial, floor, ceiling time.Duration) time.Duration {
	if e.samples == 0 {
		return min(max(initial, floor), ceiling)
	}
	wait := e.srtt + max(rttClockGranularity, rttVarianceFactor*e.rttvar)
	return min(max(wait, floor), ceiling)
}

// adaptive reports whether the wait for a port can adapt to its host at
// all. It can unless the least wait was set to the ceiling, which is how a
// caller asks for a fixed wait. Call it on a Config that withAdaptiveDefaults
// has filled.
func (c Config) adaptive() bool {
	return c.MinRTTTimeout < c.ConnectTimeout
}

// withAdaptiveDefaults fills the settings of the adaptive wait that were
// left at zero: the floor with DefaultMinRTTTimeout, never above the first
// wait or the ceiling, and the first wait with the ceiling, so that no port
// is given up sooner than the ceiling until its host has shown how quickly
// it answers.
func (c Config) withAdaptiveDefaults() Config {
	if c.MinRTTTimeout == 0 {
		c.MinRTTTimeout = min(DefaultMinRTTTimeout, c.ConnectTimeout)
		if c.InitialRTTTimeout > 0 {
			c.MinRTTTimeout = min(c.MinRTTTimeout, c.InitialRTTTimeout)
		}
	}
	if c.InitialRTTTimeout == 0 {
		c.InitialRTTTimeout = c.ConnectTimeout
	}
	return c
}

// adapts reports whether the wait for a port of the given transport adapts
// to its host. The wait for a TCP port adapts unless the caller fixed it
// (Config.adaptive). The wait for a UDP port adapts only when the caller
// also gave a bound of the adaptive wait, InitialRTTTimeout or
// MinRTTTimeout: what a host's answers teach is mostly how quickly its
// kernel reports a closed port, and a service on a UDP port may take far
// longer than that to answer a request. An IP protocol of the protocol
// scan follows the rule for a UDP port (see paced): a host that limits its
// ICMP errors is found out only by tries that wait the whole timeout.
func (s *Scanner) adapts(udp bool) bool {
	return s.cfg.adaptive() && (!udp || s.udpAdaptive)
}

// waitFor returns how long a try may wait for an answer. It is the whole
// ConnectTimeout unless the wait for the port's transport adapts (adapts),
// the try is not one that must wait the ceiling (job.full) and a later
// round of the scan sends the port the same request again; only then does
// the try wait what its host's answers show is needed.
//
// So the last try of each request a port is sent waits the ceiling, and a
// port is never taken to give no answer on a shortened wait. A TCP port is
// sent the same request on every try, and its last try is that of round
// MaxRetries; a UDP port is sent the requests written for it in turn
// (requestFor), and the last try of each request waits the ceiling. A port
// the retry sample held back misses the later rounds, and is given the
// tries it is owed by its own rule (see run.retry and run.repayShortWaits).
// A try after a pause (job.rested) waits what the host's answers show is
// needed; it never settles a port on its own, since a port it draws
// nothing from has had, or is still owed, a try of the whole ceiling.
func (s *Scanner) waitFor(j job) time.Duration {
	if j.rested && s.adapts(j.paced()) {
		return j.host.adaptedWait(s.cfg)
	}
	if j.full || !s.adapts(j.paced()) || j.round+requestsInTurn(j) > s.cfg.MaxRetries {
		return s.cfg.ConnectTimeout
	}
	return j.host.adaptedWait(s.cfg)
}

// requestsInTurn is how many requests a port's tries take in turn: one for
// a TCP port, and for a UDP port the number written for it.
func requestsInTurn(j job) int {
	if !j.udp {
		return 1
	}
	return len(probe.DatagramsFor(j.port))
}

// adaptedWait is the wait the host's answers show is needed, kept between
// the floor and the ceiling of the configuration.
func (h *hostState) adaptedWait(cfg Config) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rtt.timeout(cfg.InitialRTTTimeout, cfg.MinRTTTimeout, cfg.ConnectTimeout)
}

// answerWait builds the host's entry for the report: what the adaptive
// wait learned, and the wait it now gives a try that adapts. It is nil
// when no port of the scan has a wait that adapts (adapts is false) or the
// host gave no answer to learn from. The caller holds the host's lock.
func (h *hostState) answerWait(cfg Config, adapts bool) *output.AnswerWait {
	if !adapts || h.rtt.samples == 0 {
		return nil
	}
	return &output.AnswerWait{
		SmoothedMS: roundedMS(h.rtt.srtt),
		VarianceMS: roundedMS(h.rtt.rttvar),
		TimeoutMS:  roundedMS(h.rtt.timeout(cfg.InitialRTTTimeout, cfg.MinRTTTimeout, cfg.ConnectTimeout)),
		Samples:    h.rtt.samples,
	}
}
