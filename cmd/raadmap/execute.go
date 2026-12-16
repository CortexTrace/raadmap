package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/scan"
)

// streamWhileScanning reports whether JSON lines are written port by port
// while the scan runs, so a long scan shows its results as it finds them. A
// line already written cannot be changed, so a run that adds product
// identifiers and vulnerabilities to its records after the scan does not
// stream: its JSON lines are written from the finished report like every
// other format, and every line carries what was added.
func streamWhileScanning(plan *cli.Plan) bool {
	return !plan.MatchVulnerabilities
}

// errStopped is returned when the scan was interrupted. What it found up
// to then has been written.
var errStopped = errors.New("the scan was stopped before it finished; the results written are partial")

// collector gathers the records of a scan as the engine emits them, from
// several goroutines at once, and passes each to the streaming outputs.
type collector struct {
	mu      sync.Mutex
	records []output.Record
	sinks   *sinks
}

// add stores one record and streams it.
func (c *collector) add(r output.Record) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, r)
	c.sinks.stream(r)
}

// openCount returns how many open ports have been found so far.
func (c *collector) openCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.records {
		if r.State == output.StateOpen {
			n++
		}
	}
	return n
}

// execute runs the planned scan and writes its results: every output asked
// for, then the closing remarks on standard error. newFinder makes the
// finder of local network discovery; a run passes systemFinder.
//
// Everything that can stop a run without the network is done first: the
// formats, the databases, what this system allows, the targets the operator
// named, the output files. Only then is anything sent, at the pace of the
// scan, so a run that cannot write its results never puts a packet on the
// network.
func execute(ctx context.Context, plan *cli.Plan, args []string, streams stdio, newFinder finderMaker) error {
	if err := formatsReady(plan.Outputs); err != nil {
		return err
	}
	cfg := plan.Scan
	if cfg.Identify {
		var err error
		if cfg.DB, err = loadDB(plan.DBDir); err != nil {
			return fmt.Errorf("fingerprint database: %w", err)
		}
	}
	match, err := newMatcher(plan)
	if err != nil {
		return fmt.Errorf("product identifier table: %w", err)
	}
	scr := newScreen(streams.err, plan)
	finder, err := prepareLocal(ctx, plan, scr, newFinder)
	if err != nil {
		// The notes say what was left out (a network of public addresses,
		// this machine's own address), which is often why nothing is left.
		scr.notes(plan)
		return err
	}
	if finder != nil {
		defer finder.Close()
	}
	cfg.Local = plan.Scan.Local
	cfg.Logf = scr.logf
	scanner, err := scan.New(cfg)
	if err != nil {
		return err
	}
	out, err := openSinks(plan.Outputs, streams.out, streamWhileScanning(plan), plan.Text)
	if err != nil {
		return err
	}
	defer out.close()

	// From here on the run sends. The notes so far come first, so the
	// operator reads what will be left out before anything goes out.
	scr.notes(plan)
	if err := findIPv6Devices(ctx, plan, finder, scanner.Pace); err != nil {
		scr.notes(plan)
		return err
	}
	scr.start(plan)
	col := &collector{sinks: out}
	started := time.Now()
	stopProgress := scr.progress(plan.StatsEvery, scanner, col)
	stats := scanner.Run(ctx, plan.Targets, plan.Ports, col.add)
	stopProgress()
	stopped := ctx.Err() != nil

	report := buildReport(args, started, stats, col.records, plan.Ports)
	addTableCaveats(&report, finder)
	addVendorNote(&report)
	match.annotate(&report)
	writeErr := out.finish(report)
	scr.remarks(report, remarkFacts{
		plan:             plan,
		localFailures:    scanner.LocalFailures(),
		localRetries:     scanner.LocalRetries(),
		downWithoutTable: scanner.DownWithoutTable(),
		stopped:          stopped,
	})
	switch {
	case writeErr != nil:
		return writeErr
	case stopped:
		return errStopped
	}
	return nil
}

// buildReport assembles everything the scan produced, with the records in
// the order of the hosts and, within a host, of the ports. scanned is the
// list of ports tried on every address.
func buildReport(args []string, started time.Time, stats output.Stats, records []output.Record, scanned []int) output.Report {
	order := make(map[string]int, len(stats.HostDetails))
	for i, h := range stats.HostDetails {
		order[h.IP] = i
	}
	sorted := slices.Clone(records)
	slices.SortStableFunc(sorted, func(a, b output.Record) int {
		if order[a.IP] != order[b.IP] {
			return order[a.IP] - order[b.IP]
		}
		return a.Port - b.Port
	})
	return output.Report{
		Version:  probe.Version,
		Args:     append([]string{programName}, args...),
		Started:  started,
		Finished: time.Now(),
		Stats:    stats,
		Records:  sorted,

		ScannedPorts: scanned,
	}
}

// loadDB returns the built-in database or one read from dir.
func loadDB(dir string) (*fingerprint.DB, error) {
	if dir == "" {
		return db.Load()
	}
	return fingerprint.Load(os.DirFS(dir), probe.IDs())
}
