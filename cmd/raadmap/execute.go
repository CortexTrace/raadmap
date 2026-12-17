package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/packet"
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

// transportOpener opens the packet transport of a half-open scan. A run
// passes nil, which means the system's own (scan.Config.OpenTransport); a
// test passes one that exists only in memory.
type transportOpener func(deliver func(packet.Reply)) (packet.Transport, error)

// execute runs the planned scan and writes its results: every output asked
// for, then the closing remarks on standard error. newFinder makes the
// finder of local network discovery; a run passes systemFinder. transport
// opens the sockets of a half-open scan; a run passes nil.
//
// Everything that can stop a run without the network is done first: the
// formats, the databases, what this system allows, the targets the operator
// named, the output files. Only then is anything sent, at the pace of the
// scan, so a run that cannot write its results never puts a packet on the
// network.
//
// transport opens the packet transport of a half-open scan; nil means the
// system's own. earlier is the scan the run continues (--resume), or nil.
// Its results are put into the run before anything is sent, so that a run
// stopped a second time still leaves everything the first one found.
func execute(ctx context.Context, plan *cli.Plan, args []string, streams stdio, newFinder finderMaker, transport transportOpener, earlier *earlierScan) error {
	if err := formatsReady(plan.Outputs); err != nil {
		return err
	}
	if plan.Scan.Identify {
		var err error
		if plan.Scan.DB, err = loadDB(plan.DBDir); err != nil {
			return fmt.Errorf("fingerprint database: %w", err)
		}
	}
	match, err := newMatcher(plan)
	if err != nil {
		return fmt.Errorf("product identifier table: %w", err)
	}
	scr := newScreen(streams.err, streams.errPaint(), plan)
	if streams.errTerminal() {
		scr.noteWidth = output.DefaultTextWidth
	}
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
	choosePacketDiscovery(plan, finder, transport)
	// The configuration is taken only now: preparing local discovery may
	// add to it (the echo request -PE sends a target elsewhere), and so
	// may the choice of the default methods of host discovery.
	cfg := plan.Scan
	cfg.Logf = scr.logf
	cfg.OpenTransport = transport
	if plan.PacketTrace {
		cfg.PacketTrace = scr.packetTrace
	}
	if plan.VersionTrace {
		cfg.VersionTrace = scr.versionTrace
	}
	// A scan that needs privileges this program lacks stops here, before
	// an output file is opened or anything is sent.
	scanner, err := scan.New(cfg)
	if err != nil {
		return err
	}
	defer scanner.Close()
	started := time.Now()
	head := buildReport(args, started, plan)
	out, err := openSinks(plan.Outputs, streams.out, sinkOptions{
		stream: streamWhileScanning(plan), text: plan.Text, screenPaint: screenPaint(plan, streams), appendTo: plan.AppendOutput,
		run: output.RunInfoOf(head), resumed: earlier.fileInfo(),
	})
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
	todo := plan.Targets
	if earlier != nil {
		for _, record := range earlier.keptRecords(plan.MatchVulnerabilities) {
			col.add(record)
		}
		todo = earlier.todo(plan.Targets)
		scr.continuing(earlier, len(todo))
	}
	stopProgress := scr.progress(plan.StatsEvery, scanner, col)
	stats := scanner.RunPorts(ctx, todo, portLists(plan), col.add)
	stopProgress()
	stopped := ctx.Err() != nil
	if earlier != nil {
		stats = earlier.merge(plan.Targets, stats)
	}

	report := finishReport(head, stats, col.records)
	if earlier != nil {
		earlier.addTo(&report, len(todo))
	}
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

// screenPaint is the palette of the readable report on standard output:
// that of the stream when the report goes there, and none otherwise, so
// that a console is not prepared for colour that is never written to it.
func screenPaint(plan *cli.Plan, streams stdio) colour.Palette {
	if !reportOnStdout(plan.Outputs) {
		return colour.Off()
	}
	return streams.outPaint()
}

// portLists are the ports of every transport the plan scans, and its IP
// protocol numbers.
func portLists(plan *cli.Plan) scan.PortLists {
	return scan.PortLists{TCP: plan.Ports, UDP: plan.UDPPorts, SCTP: plan.SCTPPorts, Protocols: plan.Protocols}
}

// portCount is how many ports of every transport, protocol numbers
// included, the plan scans on each address.
func portCount(plan *cli.Plan) int {
	return len(plan.Ports) + len(plan.UDPPorts) + len(plan.SCTPPorts) + len(plan.Protocols)
}

// scanType names a technique as the report does.
func scanType(technique scan.Technique) string {
	switch technique {
	case scan.TechniqueSYN:
		return output.ScanSYN
	case scan.TechniqueACK:
		return output.ScanACK
	case scan.TechniqueWindow:
		return output.ScanWindow
	case scan.TechniqueMaimon:
		return output.ScanMaimon
	}
	return output.ScanConnect
}

// buildReport starts the report of a run: everything that is known before
// the scan, which is also what the first line of its JSON lines says.
func buildReport(args []string, started time.Time, plan *cli.Plan) output.Report {
	return output.Report{
		Version:          probe.Version,
		Args:             append([]string{programName}, args...),
		Started:          started,
		Scan:             scanType(plan.Scan.Technique),
		ScannedPorts:     plan.Ports,
		ScannedUDPPorts:  plan.UDPPorts,
		ScannedSCTPPorts: plan.SCTPPorts,
		ScannedProtocols: plan.Protocols,
		Plan:             plan.Digest(),
		Stylesheet:       plan.Stylesheet,
	}
}

// finishReport completes a report with what the scan produced, the records
// in the order of the hosts and, within a host, of the ports.
func finishReport(report output.Report, stats output.Stats, records []output.Record) output.Report {
	order := make(map[string]int, len(stats.HostDetails))
	for i, h := range stats.HostDetails {
		order[h.IP] = i
	}
	sorted := slices.Clone(records)
	slices.SortStableFunc(sorted, func(a, b output.Record) int {
		if order[a.IP] != order[b.IP] {
			return order[a.IP] - order[b.IP]
		}
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Protocol, b.Protocol)
	})
	report.Finished = time.Now()
	report.Stats = stats
	report.Records = sorted
	return report
}

// loadDB returns the built-in database or one read from dir.
func loadDB(dir string) (*fingerprint.DB, error) {
	if dir == "" {
		return db.Load()
	}
	return fingerprint.Load(os.DirFS(dir), probe.IDs())
}
