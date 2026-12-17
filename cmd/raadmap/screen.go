package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/terminal"
)

// progressSource is what a progress line is drawn from; the scanner
// satisfies it.
type progressSource interface {
	Progress() (done, total int64)
	CurrentRate() float64
}

// noteLabel opens every note the screen prints, as it opens every closing
// note of the readable report.
const noteLabel = output.NoteLabel

// screen writes what a person watching the scan sees on standard error:
// notes before the scan, messages and progress during it, and the summary
// after it. Every line leaves through write, which makes it safe for a
// terminal and takes the lock, so no line reaches the terminal raw and
// lines never interleave.
type screen struct {
	mu sync.Mutex
	w  io.Writer
	// paint colours the label of a note where standard error is coloured.
	paint colour.Palette
	// quiet silences everything.
	quiet bool
	// verbosity is 0 to 3.
	verbosity int
	// began is when the screen was made, the zero of the times it prints.
	began time.Time
	// noteWidth is the column a note wraps at, on a terminal; zero keeps
	// each note on one line, for a file or a program that reads it.
	noteWidth int
	// noted is how many of the plan's notes have been printed.
	noted int
}

// newScreen returns the screen for a plan, painting with the palette of
// the stream it writes to.
func newScreen(w io.Writer, paint colour.Palette, plan *cli.Plan) *screen {
	return &screen{w: w, paint: paint, quiet: plan.Quiet, verbosity: plan.Verbosity, began: time.Now()}
}

// noteLines are the lines one note is printed on: the label, then the
// note as it is printed on a line of its own (output.PrintedNote), whoever
// worded it: a note of the plan, of local network discovery or of the
// report. The readable report prints its closing notes from the same
// text, so a note reads the same on the screen and in the report, to the
// character where a long one is cut. On a terminal a note longer than
// noteWidth wraps under its text, as in the report; elsewhere it stays on
// one line (output.NoteLines).
func (s *screen) noteLines(note string) []string {
	return output.NoteLines(note, s.noteWidth)
}

// write prints lines, unless the screen is quiet. It is the screen's only
// way to its writer. Each line is made safe for a terminal on the way
// (internal/terminal), whatever part of the program wrote it and wherever
// its words come from, so no method of the screen has to know which of its
// words are RaadMap's own. Lines given together are printed together.
//
// A line that is a note opens with the label of one, and that label is
// yellow where standard error is coloured; every other word is plain.
func (s *screen) write(lines ...string) {
	if s.quiet || len(lines) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	terminal.WriteOpened(s.w, s.paint, colour.Note, output.NoteOpening, lines...)
}

// printf writes one line, unless the screen is quiet.
func (s *screen) printf(format string, args ...any) {
	s.write(fmt.Sprintf(format, args...))
}

// logf receives the engine's messages; it is the scan's Config.Logf. The
// engine sends only the levels the verbosity asks for. Its messages hold
// nothing a scanned service sent, but they name addresses, and a
// link-local address carries the name of its interface. (What a service
// sent is shown by versionTrace alone, quoted.)
func (s *screen) logf(_ int, format string, args ...any) {
	s.printf("[%7.2fs] "+format, append([]any{time.Since(s.began).Seconds()}, args...)...)
}

// packetTrace receives the lines of the packet trace; it is the scan's
// Config.PacketTrace when --packet-trace was given. Each is printed with
// the time since the run began, like a message of the engine, so the two
// read in one order.
func (s *screen) packetTrace(line string) {
	s.printf("[%7.2fs] %s", time.Since(s.began).Seconds(), line)
}

// versionTrace receives every step of the conversations of identification;
// it is the scan's Config.VersionTrace when --version-trace was given. Each
// step is one line, whatever the verbosity: the request or the answer, how
// long it was and its first bytes. The bytes are a service's own, or RaadMap's request
// to it, and are quoted as the evidence of a report is (output.Quote), so
// a byte that does not print is shown as an escape and nothing a service
// sent can act on the terminal.
func (s *screen) versionTrace(step probe.Trace) {
	direction, verb := "to", "sent"
	if !step.Sent {
		direction, verb = "from", "read"
	}
	inside := ""
	if step.TLS {
		inside = " inside TLS"
	}
	what := fmt.Sprintf("%d byte(s)", step.Size)
	switch {
	case step.Size == 0:
		what = "nothing"
	case step.Size > len(step.Data):
		what += fmt.Sprintf(", the first %d: \"%s\"", len(step.Data), output.Quote(step.Data))
	default:
		what += fmt.Sprintf(": \"%s\"", output.Quote(step.Data))
	}
	s.logf(scan.LogInfo, "Probe %s %s %s%s: %s %s", step.Probe, direction, step.Address, inside, verb, what)
}

// continuing says, when asked to say more, what a run that continues an
// earlier scan takes from it and what it scans itself.
func (s *screen) continuing(earlier *earlierScan, todo int) {
	if s.verbosity == 0 {
		return
	}
	s.printf("Continuing the scan in %s: %d address(es) are taken from it as they stand, %d are scanned now.",
		output.EchoQuoted(earlier.path), len(earlier.finished), todo)
}

// notes prints the plan's notes: what the operator should know before the
// scan starts. A plan gains notes as a run is prepared, so notes may be
// called more than once; each note is printed once, by the first call that
// finds it.
func (s *screen) notes(plan *cli.Plan) {
	s.mu.Lock()
	fresh := plan.Notes[min(s.noted, len(plan.Notes)):]
	s.noted = len(plan.Notes)
	s.mu.Unlock()
	for _, note := range fresh {
		s.write(s.noteLines(note)...)
	}
}

// start prints the plan's notes and, when asked to say more, what the scan
// is about to do.
func (s *screen) start(plan *cli.Plan) {
	s.notes(plan)
	if s.verbosity == 0 {
		return
	}
	cfg := plan.Scan
	what := fmt.Sprintf("%d port(s) each", len(plan.Ports))
	if portCount(plan) > len(plan.Ports) {
		var parts []string
		for _, kind := range []struct {
			n    int
			name string
		}{{len(plan.Ports), "TCP port(s)"}, {len(plan.UDPPorts), "UDP port(s)"}, {len(plan.SCTPPorts), "SCTP port(s)"}, {len(plan.Protocols), "IP protocol(s)"}} {
			if kind.n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", kind.n, kind.name))
			}
		}
		what = strings.Join(parts, ", ") + " each"
	}
	if cfg.DiscoveryOnly {
		what = "host discovery only"
	}
	s.printf("Starting RaadMap %s: %d address(es), %s. Timing template %d (%s): at most %d new connections a second, %d in flight, %s for a port to answer, a silent port tried %d more time(s).",
		probe.Version, len(plan.Targets), what, plan.Template.Number, plan.Template.Name,
		cfg.Rate, cfg.Concurrency, cfg.ConnectTimeout, cfg.MaxRetries)
	if cfg.Discovers(portCount(plan)) {
		s.printf("Host discovery %s; a host that answers none of it is not scanned.", discoveryTries(cfg))
	}
}

// discoveryTries says what host discovery does, for a message: the ports
// it connects to and, when discovery on attached networks is in use, the
// methods of that as well.
func discoveryTries(cfg scan.Config) string {
	if cfg.Local.Finder == nil {
		if cfg.Technique == scan.TechniqueSYN {
			return "sends a SYN to port(s) " + joinInts(cfg.DiscoveryPorts)
		}
		return "connects to port(s) " + joinInts(cfg.DiscoveryPorts)
	}
	return "tries " + cfg.DiscoveryMethods()
}

// localLogf receives the messages of local network discovery, which it
// sends only when the operator asked to hear more.
func (s *screen) localLogf(format string, args ...any) {
	if s.verbosity >= scan.LogInfo {
		s.logf(scan.LogInfo, format, args...)
	}
}

// localNotef receives what local network discovery says the operator
// should not miss, because it can leave the results incomplete. It is
// printed as a note the moment it is known, whatever the verbosity; only -q
// silences it, as it silences every note.
//
// Such a note carries text RaadMap did not write: the reason a reading of
// the neighbour table failed, in the words of whatever reported it. It is
// sanitised and cut as the closing note of the readable report is
// (noteLines) and, like every line of the screen, checked once more by
// write, so the note shows what the closing note of the readable report
// shows.
func (s *screen) localNotef(format string, args ...any) {
	s.write(s.noteLines(fmt.Sprintf(format, args...))...)
}

// progress prints a progress line every interval until the returned
// function is called. A zero interval prints nothing.
func (s *screen) progress(every time.Duration, src progressSource, col *collector) (stop func()) {
	if every <= 0 || s.quiet {
		return func() {}
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				s.printf("%s", progressLine(src, col.openCount(), time.Since(s.began)))
			}
		}
	})
	return func() {
		close(done)
		wg.Wait()
	}
}

// Units of a progress line.
const (
	// percent is the scale of a share printed as a percentage.
	percent = 100
	// progressPrecision is what the elapsed time is rounded to.
	progressPrecision = 100 * time.Millisecond
)

// progressLine describes how far the scan has got.
func progressLine(src progressSource, open int, elapsed time.Duration) string {
	done, total := src.Progress()
	line := fmt.Sprintf("Progress after %s: %d of %d port(s) settled", elapsed.Round(progressPrecision), done, total)
	if total > 0 {
		line += fmt.Sprintf(" (%.1f%%)", percent*float64(done)/float64(total))
	}
	line += fmt.Sprintf(", %d open so far, pace %.0f connections a second", open, src.CurrentRate())
	if left := timeLeft(done, total, elapsed); left > 0 {
		line += fmt.Sprintf(", about %s left", left.Round(time.Second))
	}
	return line
}

// timeLeft estimates the time the remaining ports will take at the pace
// kept so far, or zero when there is nothing to base an estimate on.
func timeLeft(done, total int64, elapsed time.Duration) time.Duration {
	if done <= 0 || total <= done {
		return 0
	}
	perPort := float64(elapsed) / float64(done)
	return time.Duration(perPort * float64(total-done))
}

// joinInts lists numbers for a message.
func joinInts(numbers []int) string {
	text := make([]string, len(numbers))
	for i, n := range numbers {
		text[i] = strconv.Itoa(n)
	}
	return strings.Join(text, ", ")
}

// Compile-time check that the scanner can feed progress lines.
var _ progressSource = (*scan.Scanner)(nil)
