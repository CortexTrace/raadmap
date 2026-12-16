package scan

import (
	"context"
	"sync"
	"time"
)

// Limiter tuning.
const (
	// burstWindow is how far behind its schedule the limiter may fall and
	// still catch up when connections are less than this far apart. A timer
	// on a busy machine wakes a millisecond or so late; without the window
	// every late wake-up would be lost time and a fast scan would never
	// reach the rate it was asked for.
	burstWindow = 10 * time.Millisecond
	// timerSlack is the lateness a slower schedule absorbs, so one late
	// wake-up does not push every later connection back.
	timerSlack = 2 * time.Millisecond
	// minInterval keeps the schedule moving for any rate a caller sets.
	minInterval = time.Nanosecond
)

// limiter hands out evenly spaced slots for new connections at a rate that
// can change while a scan runs. It is shared by the connect scan and the
// service probes, so the rate bounds every connection RaadMap opens.
type limiter struct {
	mu sync.Mutex
	// interval is the time between two slots.
	interval time.Duration
	// allowance is how far in the past a slot may lie and still be used.
	allowance time.Duration
	// next is the time of the next free slot.
	next time.Time
}

// newLimiter returns a limiter allowing perSecond connections each second.
func newLimiter(perSecond int) *limiter {
	l := &limiter{}
	l.setRate(float64(perSecond))
	return l
}

// setRate changes the rate for every slot not yet handed out.
func (l *limiter) setRate(perSecond float64) {
	interval := max(time.Duration(float64(time.Second)/perSecond), minInterval)
	allowance := timerSlack
	if interval < burstWindow {
		allowance = burstWindow
	}
	l.mu.Lock()
	l.interval, l.allowance = interval, allowance
	l.mu.Unlock()
}

// reserve takes the next slot and returns its time. A schedule that has
// fallen further behind than the allowance starts again from now, so an idle
// spell never turns into a burst once work resumes; a schedule that is only
// slightly late keeps its slots and catches up.
func (l *limiter) reserve(now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.next.Before(now.Add(-l.allowance)) {
		l.next = now
	}
	slot := l.next
	l.next = slot.Add(l.interval)
	return slot
}

// wait blocks until the caller may open a connection.
func (l *limiter) wait(ctx context.Context) error {
	delay := time.Until(l.reserve(time.Now()))
	if delay <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
