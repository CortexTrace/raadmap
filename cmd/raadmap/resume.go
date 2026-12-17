package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/targets"
)

// This file continues a scan that was stopped (--resume). The earlier scan
// is read back from the JSON lines it wrote. Every address it was done with
// is taken as it stands, with its ports; every other address is scanned,
// and the two are written together as one complete report.

// recordedLineShown is printed on standard error, whatever -q says, before
// a run that repeats the command line recorded in the file it continues. It
// takes the file and the command line, each escaped for the terminal.
const recordedLineShown = "Continuing with the command line recorded in %s: %s"

// earlierScan is the scan a run continues.
type earlierScan struct {
	// path is the file it was read from, as the operator named it, and
	// file what the system says of that file, by which an output of this
	// run that is the same file is recognised.
	path string
	file os.FileInfo
	// run is the line that opened the scan.
	run output.RunInfo
	// finished holds the host line of every address the scan was done
	// with, by address, and records the port lines of those addresses.
	finished map[string]output.Host
	records  []output.Record
	// caveats are the caveats the scan closed with.
	caveats []output.Caveat
}

// loadEarlier reads the scan to continue from its JSON lines.
func loadEarlier(path string) (*earlierScan, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot continue the scan: %w", output.EchoPathError(err))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot continue the scan: %w", output.EchoPathError(err))
	}
	read, err := output.ReadJSONLines(f)
	if err != nil {
		if errors.Is(err, output.ErrNotJSONLines) {
			return nil, fmt.Errorf("cannot continue from %s: the file is %w; --resume takes the file a scan wrote with -oJ", output.EchoQuoted(path), err)
		}
		return nil, fmt.Errorf("cannot continue from %s: %w", output.EchoQuoted(path), err)
	}
	e := &earlierScan{path: path, file: info, run: read.Run, finished: make(map[string]output.Host), caveats: read.Caveats}
	for _, host := range read.Hosts {
		if !host.Unfinished {
			e.finished[host.IP] = host
		}
	}
	for _, record := range read.Records {
		if _, done := e.finished[record.IP]; done {
			e.records = append(e.records, record)
		}
	}
	return e, nil
}

// fileInfo returns what the system says of the file the scan was read
// from, or nil when the run continues no scan.
func (e *earlierScan) fileInfo() os.FileInfo {
	if e == nil {
		return nil
	}
	return e.file
}

// args returns the command line the earlier scan was run with, without
// the program's name.
func (e *earlierScan) args() []string {
	if len(e.run.Args) == 0 {
		return nil
	}
	return e.run.Args[1:]
}

// recordedArgs returns the command line recorded in the file, for a run
// that names no targets of its own, after checking that this version of
// RaadMap can read it.
func (e *earlierScan) recordedArgs() ([]string, error) {
	args := e.args()
	opts, err := cli.Parse(args)
	switch {
	case err != nil:
		return nil, fmt.Errorf("cannot continue from %s: this version of RaadMap cannot read the command line recorded in it (%w)", output.EchoQuoted(e.path), err)
	case opts.Resume != "" || !namesTargets(opts):
		return nil, fmt.Errorf("cannot continue from %s: it records no command line of a scan; give the targets and options of the scan after --resume", output.EchoQuoted(e.path))
	}
	if err := e.checkRecordedOutputs(opts.Outputs); err != nil {
		return nil, err
	}
	return slices.Clone(args), nil
}

// checkRecordedOutputs holds the outputs of a command line read from the
// file to the folder that holds the file. The file may have been written by
// someone else, and the run writes as the person who runs it, so the
// command line it records may only write beside it: every output must lie
// inside that folder, none may be a symbolic link, and its JSON lines must
// be the file itself. A run that names its own targets brings its own
// command line and is not held to this.
func (e *earlierScan) checkRecordedOutputs(outputs []cli.Output) error {
	folder, err := filepath.Abs(filepath.Dir(e.path))
	if err != nil {
		return e.outputRefused(e.path, "its folder cannot be settled")
	}
	realFolder, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return e.outputRefused(e.path, "its folder cannot be settled")
	}
	writesHere := false
	for _, o := range outputs {
		if o.Path == cli.StdoutPath {
			continue
		}
		path, err := filepath.Abs(filepath.Clean(o.Path))
		if err != nil || !inside(folder, path) {
			return e.outputRefused(o.Path, "it lies outside the folder that holds the file")
		}
		// A folder on the way that is a link may lead out of the folder
		// although the path reads as inside it.
		if parent, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil && parent != realFolder && !inside(realFolder, parent) {
			return e.outputRefused(o.Path, "a folder on its way is a link that leads outside the folder that holds the file")
		}
		held, err := os.Lstat(path)
		if err == nil && held.Mode()&os.ModeSymlink != 0 {
			return e.outputRefused(o.Path, "it is a symbolic link")
		}
		if o.Format == output.FormatJSONLines {
			if err != nil || !os.SameFile(held, e.file) {
				return e.outputRefused(o.Path, "the JSON lines it names are not the file being continued")
			}
			writesHere = true
		}
	}
	if !writesHere {
		return fmt.Errorf("cannot continue from %s with the command line recorded in it: that command line writes its JSON lines to no file, or to another file than this one. "+
			"Give the targets and options of the scan after --resume yourself", output.EchoQuoted(e.path))
	}
	return nil
}

// outputRefused is the error for an output of the recorded command line
// that the run will not write.
func (e *earlierScan) outputRefused(path, reason string) error {
	return fmt.Errorf("cannot continue from %s with the command line recorded in it: it names the output %s, and %s. "+
		"Outputs recorded in the file must sit beside it. Give the targets and options of the scan after --resume yourself",
		output.EchoQuoted(e.path), output.EchoQuoted(path), reason)
}

// inside reports whether path lies below folder. Both are absolute and
// clean; the folder itself is not inside.
func inside(folder, path string) bool {
	rel, err := filepath.Rel(folder, path)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// recordedLine is the command line recorded in the file as the run shows
// it: each word escaped for the terminal, and a word that holds a space,
// or none at all, in quotes so that it reads as one.
func (e *earlierScan) recordedLine() string {
	words := make([]string, len(e.run.Args))
	for i, w := range e.run.Args {
		if w == "" || strings.ContainsAny(w, " \t") {
			words[i] = output.EchoQuoted(w)
		} else {
			words[i] = output.Echo(w)
		}
	}
	return strings.Join(words, " ")
}

// check refuses a plan that is not the scan the file holds, and a file
// whose scan left nothing to continue.
func (e *earlierScan) check(plan *cli.Plan) error {
	if e.run.Plan != plan.Digest() {
		return fmt.Errorf("cannot continue from %s: it was written by a scan of other targets or ports, or with other options that shape a result. "+
			"Its command line was: %s. Give --resume %s without targets to repeat that command line",
			output.EchoQuoted(e.path), output.Echo(strings.Join(e.run.Args, " ")), output.Echo(e.path))
	}
	if len(e.todo(plan.Targets)) == 0 {
		return fmt.Errorf("there is nothing to continue: the scan in %s was done with every one of its %d address(es)", output.EchoQuoted(e.path), len(plan.Targets))
	}
	return nil
}

// todo returns the targets the earlier scan was not done with, in order.
func (e *earlierScan) todo(all []targets.Target) []targets.Target {
	var rest []targets.Target
	for _, t := range all {
		if _, done := e.finished[t.Addr.String()]; !done {
			rest = append(rest, t)
		}
	}
	return rest
}

// keptRecords returns the port lines taken from the earlier scan. When
// this run matches vulnerabilities itself, what the earlier scan matched is
// left behind: every port of the report is then matched against the index
// as it is today, the ports taken over like the ports scanned now.
func (e *earlierScan) keptRecords(matching bool) []output.Record {
	kept := slices.Clone(e.records)
	if !matching {
		return kept
	}
	for i := range kept {
		kept[i] = withoutMatches(kept[i])
	}
	return kept
}

// withoutMatches returns a record without its product identifiers and
// without anything vulnerability matching added to it.
func withoutMatches(r output.Record) output.Record {
	r.CPE, r.Vulnerabilities, r.RuledOut = nil, nil, nil
	r.VulnerabilitiesMatched, r.VulnerabilitiesScoped, r.Conditional = 0, 0, 0
	r.RuledOutTotal, r.RuledOutKnownExploited = 0, 0
	return r
}

// merge puts the hosts taken from the earlier scan and the hosts scanned
// now into one set of totals, in the order of the run's targets: the
// counts of their TCP ports and, apart, of their UDP and SCTP ports and
// their IP protocols.
func (e *earlierScan) merge(all []targets.Target, now output.Stats) output.Stats {
	scanned := make(map[string]output.Host, len(now.HostDetails))
	for _, host := range now.HostDetails {
		scanned[host.IP] = host
	}
	merged := output.Stats{Hosts: len(all), Ports: now.Ports, UDPPorts: now.UDPPorts, SCTPPorts: now.SCTPPorts, Protocols: now.Protocols, Elapsed: now.Elapsed}
	for _, t := range all {
		host, known := e.finished[t.Addr.String()]
		if !known {
			if host, known = scanned[t.Addr.String()]; !known {
				continue
			}
		}
		merged.HostDetails = append(merged.HostDetails, host)
		merged.Open += host.Open
		merged.Closed += host.Closed
		merged.Filtered += host.Filtered
		merged.Unfiltered += host.Unfiltered
		merged.OpenFiltered += host.OpenFiltered
		for _, kind := range []struct {
			counts *output.PortCounts
			total  *output.PortCounts
		}{{host.UDP, &merged.UDP}, {host.SCTP, &merged.SCTP}, {host.Protocols, &merged.ProtocolCounts}} {
			if kind.counts != nil {
				kind.total.Add(*kind.counts)
			}
		}
	}
	return merged
}

// addTo adds to a report what the earlier scan closed with: its caveats,
// each once, and a note that says how much of the report was taken over.
func (e *earlierScan) addTo(report *output.Report, scannedNow int) {
	for _, caveat := range e.caveats {
		if !slices.Contains(report.Caveats, caveat) {
			report.Caveats = append(report.Caveats, caveat)
		}
	}
	report.AddNotef(continuedNote, len(e.finished), output.EchoQuoted(e.path), scannedNow)
}
