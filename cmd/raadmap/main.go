// Command raadmap scans TCP ports and identifies the services behind them.
//
// Usage:
//
//	raadmap [options] target [target ...]
//	raadmap vuln <update|status|lookup> [flags]
//	raadmap vendor <update|status|lookup> [flags]
//
// The readable report goes to standard output, and every other format to the
// file named with its output option; notes, progress and closing remarks go
// to standard error. Run "raadmap -h" for every option, or read
// docs/REFERENCE.md. The vuln commands keep the local vulnerability index;
// docs/VULNERABILITIES.md describes them. The vendor commands keep the local
// copy of the registry that names the maker of a hardware address;
// docs/VENDORS.md describes them.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/terminal"
	"github.com/cortextrace/raadmap/internal/vulncli"
)

// Exit codes.
const (
	// exitOK means the scan ran to its end.
	exitOK = 0
	// exitError means the scan could not start, could not finish or could
	// not write its results.
	exitError = 1
	// exitUsage means the command line was wrong or asked for something
	// RaadMap refuses.
	exitUsage = 2
)

// programName is how messages name the program.
const programName = "raadmap"

// vendorCommand is the first argument that hands the rest of the command
// line to the vendor commands (update, status, lookup), which keep the local
// copy of the registry of hardware address blocks. vulnCommand, which does
// the same for the vulnerability commands, is beside the matcher
// (vulnerabilities.go).
const vendorCommand = "vendor"

// helpHint follows every usage error.
const helpHint = "Run \"raadmap -h\" for the options."

// stdio is the three standard streams, passed around so tests can supply
// their own.
type stdio struct {
	in       io.Reader
	out, err io.Writer
}

// machine is what a run takes from the computer it runs on, beyond its
// standard streams: the networks it is attached to, and the finder of local
// network discovery. A run uses thisMachine; a test passes a machine whose
// networks and finder are scripted, and so drives the whole command without
// a network.
type machine struct {
	// networks lists the networks the machine is directly attached to; nil
	// means those of this system (see cli.Env).
	networks func() ([]discover.Network, error)
	// finder makes the finder of local network discovery.
	finder finderMaker
}

// thisMachine is the computer the program runs on.
var thisMachine = machine{finder: systemFinder}

// main runs the command and exits with its code.
func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is main without the process exit, so it can be tested.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runOn(thisMachine, args, stdin, stdout, stderr)
}

// runOn runs the command on a machine and returns its exit code.
func runOn(m machine, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		// The vulnerability and vendor commands have their own flags and
		// their own exit statuses, which mean the same as this command's.
		switch args[0] {
		case vulnCommand:
			return vulncli.Run(context.Background(), args[1:], stdout, stderr)
		case vendorCommand:
			return maker.Run(context.Background(), args[1:], stdout, stderr)
		}
	}
	streams := stdio{in: stdin, out: stdout, err: stderr}
	opts, err := cli.Parse(args)
	if err != nil {
		return fail(streams, err)
	}
	switch {
	case opts.Help:
		fmt.Fprint(stdout, cli.Help(probe.Version))
		return exitOK
	case opts.Version:
		terminal.WriteLines(stdout, programName+" "+probe.Version)
		return exitOK
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	plan, err := cli.Build(ctx, opts, cli.Env{Stdin: stdin, Networks: m.networks})
	if err != nil {
		return fail(streams, err)
	}
	if plan.ListOnly {
		listTargets(streams, plan)
		return exitOK
	}
	if err := execute(ctx, plan, args, streams, m.finder); err != nil {
		return fail(streams, err)
	}
	return exitOK
}

// fail prints an error and returns the exit code for it: exitUsage for a
// mistake in the command line or a refused option, exitError otherwise.
//
// The message is one line, made safe for a terminal by the writer every
// line of the screen goes through (terminal.WriteLines). An error can repeat words
// a note has already printed (the reason a reading failed, the name of an
// interface), and the two lines then show them the same way.
func fail(streams stdio, err error) int {
	var usage *cli.UsageError
	var refused *cli.RefusedError
	terminal.WriteLines(streams.err, programName+": "+err.Error())
	if errors.As(err, &usage) {
		terminal.WriteLines(streams.err, helpHint)
		return exitUsage
	}
	if errors.As(err, &refused) {
		return exitUsage
	}
	return exitError
}

// listTargets prints the addresses the targets expand to, one a line, and
// sends nothing to any of them. A target can carry words the operator did
// not type (the name a lookup gave it, the interface of a link-local
// address), so each line is made safe for a terminal like every other.
func listTargets(streams stdio, plan *cli.Plan) {
	for _, t := range plan.Targets {
		terminal.WriteLines(streams.out, t.String())
	}
	if plan.Quiet {
		return
	}
	terminal.WriteLines(streams.err, fmt.Sprintf("%d address(es) listed%s; nothing was sent to any of them.", len(plan.Targets), excludedNote(plan.Excluded)))
}

// excludedNote says how many addresses the exclusions removed, or nothing
// when there were none.
func excludedNote(excluded int) string {
	if excluded == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d more excluded)", excluded)
}
