package scan

import (
	"context"
	"time"
)

// This file paces the datagrams sent to one host, and the probes of the IP
// protocol scan, which a host answers with the same kind of error.
//
// A host answers a datagram to a closed UDP port with an ICMP "port
// unreachable" message, and hosts limit how many ICMP errors they send: RFC
// 1812 section 4.3.2.8 asks routers to, and RFC 4443 section 2.4 requires it
// of every IPv6 node. A host that has used up its allowance stays silent,
// and a closed port then looks exactly like an open or filtered one.
//
// The scan cannot know a host's limit beforehand, so it reads it from the
// replies. A port that was silent on one try and is reported closed on a
// later one shows the host was holding its errors back. The same goes for a
// port reported unreachable late: a filter that rejects with an ICMP error
// is under the same limit. From then on the
// datagrams to that host are spaced out, by as much as the replies of the
// round say the host can keep up with, and its silent ports are tried again
// for as long as each round turns more of them into closed ports.
//
// A try the adaptive wait shortened needs care on both sides of that rule.
// A port may be silent on such a try only because its report was slow, and
// then its report on a later try comes about as late as the earlier wait,
// or later: that says nothing of a limit (noteLateReport). And shortened
// tries end so soon that all of a host's tries may be over before its
// allowance has refilled, so that no report is ever seen late at all. A
// host whose silences were heard on shortened tries is therefore given,
// before any of its ports is called open|filtered, one more try of each
// silent port sent after a rest (run.askAfterRest), unless a try of the
// whole timeout sent after such a rest drew nothing already.

// Pace tuning for one host.
const (
	// udpGapFloor is the least spacing put between two datagrams to a host
	// once it has been seen holding its errors back.
	udpGapFloor = 100 * time.Millisecond
	// udpGapCeiling is the most spacing the scan chooses for itself. One
	// error a second is the limit the most widespread systems ship with,
	// so a little over a second between datagrams lets every closed port
	// be reported. A caller's minimum rate lowers it (Config.MinRate).
	udpGapCeiling = 1100 * time.Millisecond
	// udpGapGrowth multiplies the spacing each time a round shows it is
	// still too tight.
	udpGapGrowth = 2
	// udpExtraRounds is how many more rounds, past the retries asked for,
	// a host's silent UDP ports may be tried while each round still turns
	// some of them into closed ports.
	udpExtraRounds = 10
	// udpJitterDivisor sets how much sooner than an earlier silent wait a
	// report must come to show it was held back rather than slow: it must
	// come within that wait less this fraction of it. The fraction left
	// over absorbs the jitter of a slow report that only just missed the
	// earlier wait.
	udpJitterDivisor = 4
	// udpRestSample is the most silent ports of one host tried after a
	// pause (run.askAfterRest). One report is all the pause has to draw,
	// so a sample spread over the silent ports does, and the cost stays
	// small on a host with many ports a filter drops.
	udpRestSample = 64
)

// udpPace is the pace of the datagrams sent to one host. The host's mutex
// guards it.
type udpPace struct {
	// gap is the least time between two datagrams to the host; zero until
	// the host has been seen holding errors back.
	gap time.Duration
	// next is the earliest moment the next datagram may be sent.
	next time.Time
	// first and last are when the first and the latest datagram of the
	// current round were sent, and sent how many there were.
	first, last time.Time
	sent        int
	// late counts the ports that were silent on an earlier try and were
	// reported closed or unreachable in the current round, in a way that
	// shows the report was held back (noteLateReport).
	late int
	// unheard holds, for each port that drew nothing on a try the adaptive
	// wait shortened, the longest such wait, by the port's index.
	unheard map[int]time.Duration
	// lastReport is when the latest ICMP report about the host came in.
	lastReport time.Time
	// restedQuiet is set once a try that waited the whole timeout drew
	// nothing although it was sent a rest after the latest report, when
	// the host's allowance must have refilled (see rested).
	restedQuiet bool
}

// reserveUDP books the host's next sending slot and returns its time.
func (h *hostState) reserveUDP(now time.Time) time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := &h.pace
	slot := now
	if p.next.After(now) {
		slot = p.next
	}
	p.next = slot.Add(p.gap)
	if p.sent == 0 {
		p.first = slot
	}
	p.last = slot
	p.sent++
	return slot
}

// waitUDPTurn waits until the host's pace allows another datagram. It
// reports false when ctx ended first.
func (h *hostState) waitUDPTurn(ctx context.Context) bool {
	delay := time.Until(h.reserveUDP(time.Now()))
	if delay <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// noteUnheard records that the port at index drew nothing on a try the
// adaptive wait shortened to wait.
func (h *hostState) noteUnheard(index int, wait time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := &h.pace
	if p.unheard == nil {
		p.unheard = make(map[int]time.Duration)
	}
	p.unheard[index] = max(p.unheard[index], wait)
}

// noteLateReport records that the port at index, silent on an earlier try,
// has now been reported closed or unreachable after latency, and counts it
// as a sign that the host's ICMP errors are being limited when the report
// shows it was held back.
//
// It was held back when one of the port's silent tries waited the whole
// timeout, which any report would have fitted inside. On a port silent on
// shortened waits alone, the report's own latency decides. A report held
// back on the earlier try and sent this time comes as quickly as the
// host's other reports, well inside the wait that earlier try had. A slow
// report comes about as late as that wait or later, since it missed it:
// that says nothing about the host's pace, so it neither widens the
// spacing nor earns the host more rounds.
func (h *hostState) noteLateReport(index int, latency time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, silent := range h.fullSilent {
		if silent.has(index) {
			h.pace.late++
			return
		}
	}
	if wait, ok := h.pace.unheard[index]; ok && latency <= wait-wait/udpJitterDivisor {
		h.pace.late++
	}
}

// noteSilentTry records a try of a paced port (job.paced) that drew
// nothing. A try sent at sent that waited the whole timeout may explain
// the host's silence (noteQuiet); one the adaptive wait shortened to wait
// leaves the port owed a try after a rest (noteUnheard).
func (h *hostState) noteSilentTry(index int, full bool, sent time.Time, wait, rest time.Duration) {
	if full {
		h.noteQuiet(sent, rest)
		return
	}
	h.noteUnheard(index, wait)
}

// noteICMPReport records an ICMP report about a paced port: when it came,
// and, on any try after the first, whether it shows the host held the
// report back on an earlier one (noteLateReport).
func (h *hostState) noteICMPReport(index, round int, latency time.Duration) {
	h.noteReport(time.Now())
	if round > 0 {
		h.noteLateReport(index, latency)
	}
}

// noteReport records that an ICMP report about the host came in at.
func (h *hostState) noteReport(at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if at.After(h.pace.lastReport) {
		h.pace.lastReport = at
	}
}

// rested reports whether a datagram sent at sent left the host a rest
// since its latest report: at least rest, the spacing that lets every
// closed port be reported under the most widespread limit. A host's
// allowance has refilled by then, so a closed port tried then is reported.
// The caller holds the host's lock.
func (p *udpPace) rested(sent time.Time, rest time.Duration) bool {
	return !p.lastReport.IsZero() && sent.Sub(p.lastReport) >= rest
}

// noteQuiet records that a try sent at sent waited the whole timeout and
// drew nothing. When it was sent after a rest, the host's silence is
// explained: its allowance had refilled, so a closed port would have been
// reported.
func (h *hostState) noteQuiet(sent time.Time, rest time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pace.rested(sent, rest) {
		h.pace.restedQuiet = true
	}
}

// unexplained reports whether the host's silence on the given ports is
// not yet explained, so that none of them may be called open|filtered
// before the host is asked again after a rest. That is so when the host
// sends ICMP reports at all, one of the ports drew nothing on a shortened
// wait, and no try sent after a rest has yet drawn nothing.
func (h *hostState) unexplained(silent []int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := &h.pace
	if p.lastReport.IsZero() || p.restedQuiet {
		return false
	}
	for _, index := range silent {
		if _, ok := p.unheard[index]; ok {
			return true
		}
	}
	return false
}

// restUDP holds the host's next datagram back until rest has passed since
// its latest report.
func (h *hostState) restUDP(rest time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := &h.pace
	if until := p.lastReport.Add(rest); until.After(p.next) {
		p.next = until
	}
}

// endUDPRound closes a round of datagrams to the host. When the round
// showed the host holding errors back it widens the spacing: to the time
// the round took for each late answer, which is the rate the host was seen
// to answer at, and to at least udpGapGrowth times the spacing before, so
// that every such round slows the scan further. ceiling bounds the result.
// The next datagram keeps the new spacing from the round's last one, which
// was booked under the old. It reports whether the round showed the host
// holding errors back, and the spacing now in force.
func (h *hostState) endUDPRound(ceiling time.Duration) (throttled bool, gap time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := &h.pace
	late, span := p.late, p.last.Sub(p.first)
	p.late, p.sent = 0, 0
	if late == 0 {
		return false, p.gap
	}
	measured := span / time.Duration(late)
	p.gap = min(max(measured, udpGapGrowth*p.gap, udpGapFloor), ceiling)
	if next := p.last.Add(p.gap); next.After(p.next) {
		p.next = next
	}
	return true, p.gap
}

// udpGapLimit is the widest spacing between two datagrams to one host under
// this configuration: udpGapCeiling, or the spacing of the minimum rate the
// caller set when that is tighter. A caller who sets a minimum rate has
// said the scan may not slow below it, whatever that costs in certainty.
func (c Config) udpGapLimit() time.Duration {
	if c.MinRate <= 0 {
		return udpGapCeiling
	}
	return min(udpGapCeiling, time.Second/time.Duration(c.MinRate))
}
