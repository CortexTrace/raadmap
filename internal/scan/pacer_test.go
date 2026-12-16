package scan

import (
	"context"
	"testing"
	"time"
)

// Simulation settings: time advances in fixed steps, and an attempt that
// draws no answer is resolved one timeout later.
const (
	simStep    = time.Millisecond
	simTimeout = 500 * time.Millisecond
)

// simulation drives a pacer against a model of a network in simulated
// time, so its behaviour over many seconds is tested in microseconds.
type simulation struct {
	p *pacer
	// answers says how many of n attempts started at time now are answered.
	answers func(now time.Duration, n int) int
	now     time.Duration
	// owed is the fraction of an attempt carried over between steps.
	owed float64
	// late holds unanswered attempts until their timeout.
	late []lateAttempt
	// sent counts every attempt started.
	sent int
}

// lateAttempt is an unanswered attempt and the time it resolves.
type lateAttempt struct {
	due time.Duration
	e   *epoch
}

// run advances the simulation by span.
func (s *simulation) run(span time.Duration) {
	for end := s.now + span; s.now < end; s.now += simStep {
		for len(s.late) > 0 && s.late[0].due <= s.now {
			s.p.end(s.late[0].e, false)
			s.late = s.late[1:]
		}
		s.owed += s.p.current() * simStep.Seconds()
		n := int(s.owed)
		s.owed -= float64(n)
		s.sent += n
		answered := s.answers(s.now, n)
		for i := range n {
			e := s.p.begin()
			if i < answered {
				s.p.end(e, true)
			} else {
				s.late = append(s.late, lateAttempt{due: s.now + simTimeout, e: e})
			}
		}
	}
}

// newSimulation returns a simulation of a pacer bounded by floor and
// ceiling.
func newSimulation(floor, ceiling int, answers func(time.Duration, int) int) *simulation {
	p := newPacer(newLimiter(ceiling), floor, ceiling, func(int, string, ...any) {})
	return &simulation{p: p, answers: answers}
}

// everything answers every attempt.
func everything(_ time.Duration, n int) int { return n }

// nothing answers no attempt, as a filter that drops every packet.
func nothing(time.Duration, int) int { return 0 }

func TestPacerStartsGentlyAndReachesTheCeiling(t *testing.T) {
	s := newSimulation(0, MaxRate, everything)
	if got := s.p.current(); got != slowStartRate {
		t.Fatalf("starting rate = %.0f, want %d", got, slowStartRate)
	}
	s.run(2 * time.Second)
	if got := s.p.current(); got != MaxRate {
		t.Errorf("rate after two clean seconds = %.0f, want the ceiling %d", got, MaxRate)
	}
}

func TestPacerNeverStartsAboveTheCeiling(t *testing.T) {
	s := newSimulation(0, 20, everything)
	s.run(time.Second)
	if got := s.p.current(); got != 20 {
		t.Errorf("rate = %.0f, want the ceiling 20", got)
	}
}

func TestPacerSettlesNearWhatTheTargetCanAnswer(t *testing.T) {
	const capacity = 250 // answers a second, as a host that limits its refusals
	var windowStart time.Duration
	used := 0
	limited := func(now time.Duration, n int) int {
		if now-windowStart >= time.Second {
			windowStart, used = now, 0
		}
		ok := min(n, capacity-used)
		used += ok
		return ok
	}
	s := newSimulation(0, 5000, limited)
	s.run(20 * time.Second)
	before := s.sent
	s.run(20 * time.Second)
	average := float64(s.sent-before) / 20
	if average < capacity/2 || average > capacity*2 {
		t.Errorf("average rate %.0f a second against a host that answers %d a second; want within a factor of two", average, capacity)
	}
}

func TestPacerDoesNotSlowDownForAFilter(t *testing.T) {
	s := newSimulation(0, 2000, nothing)
	s.run(30 * time.Second)
	if got := s.p.current(); got != 2000 {
		t.Errorf("rate against a filter that drops everything = %.0f, want the ceiling 2000", got)
	}
}

func TestPacerRecoversWhenAnswersTurnToFiltering(t *testing.T) {
	const change = 3 * time.Second
	turning := func(now time.Duration, n int) int {
		if now < change {
			return n
		}
		return 0
	}
	s := newSimulation(0, 2000, turning)
	s.run(change)
	if got := s.p.current(); got != 2000 {
		t.Fatalf("rate before the change = %.0f, want 2000", got)
	}
	s.run(20 * time.Second)
	if got := s.p.current(); got != 2000 {
		t.Errorf("rate %.0f: slowing down cannot cure a filter, so the earlier rate should be back", got)
	}
}

func TestPacerResumesRampingAfterAFalseAlarm(t *testing.T) {
	const clusterAt, clusterSize = 120, 6 // a few filtered ports side by side
	seen := 0
	clustered := func(_ time.Duration, n int) int {
		answered := 0
		for range n {
			if seen < clusterAt || seen >= clusterAt+clusterSize {
				answered++
			}
			seen++
		}
		return answered
	}
	s := newSimulation(0, MaxRate, clustered)
	s.run(15 * time.Second)
	if got := s.p.current(); got != MaxRate {
		t.Errorf("rate %.0f fifteen seconds after a handful of silent ports; want the ceiling %d again", got, MaxRate)
	}
}

func TestPacerRespectsItsFloor(t *testing.T) {
	failing := func(now time.Duration, n int) int {
		if now < time.Second {
			return n
		}
		return n / 2
	}
	s := newSimulation(800, 1000, failing)
	s.run(10 * time.Second)
	if got := s.p.current(); got < 800 {
		t.Errorf("rate %.0f fell below the floor of 800", got)
	}
}

func TestPacerFixedRateNeverMoves(t *testing.T) {
	s := newSimulation(300, 300, nothing)
	s.run(5 * time.Second)
	if got := s.p.current(); got != 300 {
		t.Errorf("rate = %.0f, want the fixed 300", got)
	}
}

func TestLocalFailureHalvesOncePerRate(t *testing.T) {
	p := newPacer(newLimiter(1000), 1000, 1000, func(int, string, ...any) {})
	p.floor = 1
	first, second := p.begin(), p.begin()
	p.localFailure(first)
	p.localFailure(second)
	if got := p.current(); got != 500 {
		t.Errorf("rate = %.0f, want 500: two failures under one rate halve it once", got)
	}
	for range 8 {
		p.localFailure(p.begin())
	}
	if got := p.current(); got < slowStartRate {
		t.Errorf("rate = %.0f: a local shortage must not slow the scan below its starting rate %d", got, slowStartRate)
	}
}

func TestLimiterFollowsANewRate(t *testing.T) {
	const calls = 5
	l := newLimiter(1000)
	l.setRate(50)
	start := time.Now()
	for range calls {
		if err := l.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if minimum := time.Second / 50 * (calls - 1); time.Since(start) < minimum {
		t.Errorf("%d calls took %s at 50 a second, want at least %s", calls, time.Since(start), minimum)
	}
}

func TestLimiterCatchesUpAfterALateWakeUp(t *testing.T) {
	l := newLimiter(MaxRate)
	base := time.Now()
	first := l.reserve(base)
	late := base.Add(burstWindow / 2)
	if slot := l.reserve(late); !slot.Before(late) {
		t.Errorf("slot %s after a late wake-up at %s: slots missed within the burst window should still be usable", slot.Sub(first), late.Sub(first))
	}
	idle := base.Add(time.Minute)
	if slot := l.reserve(idle); slot.Before(idle) {
		t.Error("an idle spell must not be turned into a burst")
	}
}

func TestLimiterStopsWithTheContext(t *testing.T) {
	l := newLimiter(1)
	_ = l.wait(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.wait(ctx); err == nil {
		t.Error("wait returned without an error after the context ended")
	}
}

func TestAutoConcurrency(t *testing.T) {
	if got := AutoConcurrency(DefaultRate, DefaultConnectTimeout); got != 200 {
		t.Errorf("default rate and timeout need %d attempts in flight, want 200", got)
	}
	if got := AutoConcurrency(1, time.Second); got != DefaultConcurrency {
		t.Errorf("a slow scan got %d, want the minimum %d", got, DefaultConcurrency)
	}
	if got := AutoConcurrency(MaxRate, 10*time.Second); got != MaxAutoConcurrency {
		t.Errorf("a huge need got %d, want the cap %d", got, MaxAutoConcurrency)
	}
	if SocketBudget() < 1 {
		t.Error("socket budget must be positive")
	}
}
