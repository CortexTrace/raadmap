// A certificate whose serial number is negative is read rather than
// refused: many devices, and Samba's own certificate, carry one, and RaadMap
// reads a certificate to describe it, not to trust it.

//go:debug x509negativeserial=1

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
	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/ifaces"
	"github.com/cortextrace/raadmap/internal/maker"
	"github.com/cortextrace/raadmap/internal/output"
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
// their own, and what the command line says about colouring the two that
// are written to.
type stdio struct {
	in       io.Reader
	out, err io.Writer
	// colour says when a stream is coloured (--color).
	colour colour.Mode
	// terminal says whether a stream is a terminal; nil means the
	// system's own answer (see machine).
	terminal func(io.Writer) colour.Stream
}

// outPaint is the palette of standard output and errPaint that of standard
// error. Each stream is judged by what it is: one may be a terminal while
// the other is a file.
func (s stdio) outPaint() colour.Palette {
	return s.paint(s.out)
}

// errPaint is the palette of standard error (see outPaint).
func (s stdio) errPaint() colour.Palette {
	return s.paint(s.err)
}

// errTerminal reports whether standard error is a terminal, where a long
// note is wrapped for a person to read.
func (s stdio) errTerminal() bool {
	describe := s.terminal
	if describe == nil {
		describe = colour.StreamOf
	}
	return describe(s.err).Terminal
}

// paint is the palette for one stream: what the command line and the
// environment ask for, on what the stream is (colour.Choose).
func (s stdio) paint(w io.Writer) colour.Palette {
	describe := s.terminal
	if describe == nil {
		describe = colour.StreamOf
	}
	return colour.Choose(s.colour, os.LookupEnv, describe(w))
}

// machine is what a run takes from the computer it runs on, beyond its
// standard streams: the networks it is attached to, the finder of local
// network discovery, the packet transport of a half-open scan and the port
// its DNS servers are asked on, and which of its streams are terminals. A
// run uses thisMachine; a test passes a machine whose networks and finder
// are scripted, and so drives the whole command without a network, or one
// whose streams are terminals, and so sees what a person at one sees.
type machine struct {
	// networks lists the networks the machine is directly attached to; nil
	// means those of this system (see cli.Env).
	networks func() ([]discover.Network, error)
	// finder makes the finder of local network discovery.
	finder finderMaker
	// transport opens the packet transport of a half-open scan; nil means
	// the system's own.
	transport transportOpener
	// dnsPort is the port the DNS servers named with --dns-servers are
	// asked on; zero means the port of the DNS (see cli.Env).
	dnsPort uint16
	// terminal says whether a stream the run writes to is a terminal, and
	// how that terminal is made to understand escape sequences; nil means
	// the system's own answer (colour.StreamOf).
	terminal func(io.Writer) colour.Stream
}

// thisMachine is the computer the program runs on.
var thisMachine = machine{finder: systemFinder}

// main runs the command and exits with its code.
func main() {
	code := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	// A console switched to colour is given back to the shell as it was.
	colour.Restore()
	os.Exit(code)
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
		case completionCommand:
			return printCompletion(args[1:], stdout, stderr)
		case manualCommand:
			return printManual(args[1:], stdout, stderr)
		}
	}
	// Until the command line has been read, the colour option is read apart
	// from the rest (colour.ModeOf), so that a mistake elsewhere in it is
	// reported in the colours asked for. Once it has been read, the parsed
	// option is the one reader.
	streams := stdio{in: stdin, out: stdout, err: stderr, colour: colour.ModeOf(args), terminal: m.terminal}
	opts, err := cli.Parse(args)
	if err != nil {
		return fail(streams, err)
	}
	streams.colour = opts.Colour
	switch {
	case opts.Help:
		fmt.Fprint(stdout, cli.Help(probe.Version))
		return exitOK
	case opts.Version:
		terminal.WriteLines(stdout, programName+" "+probe.Version)
		return exitOK
	case opts.InterfaceList:
		return listInterfaces(streams)
	}
	var earlier *earlierScan
	if opts.Resume != "" {
		fromFile := !namesTargets(opts)
		if earlier, opts, args, err = resumed(opts); err != nil {
			return fail(streams, err)
		}
		// The command line of the earlier scan may say when to colour.
		streams.colour = opts.Colour
		if fromFile {
			// A command line read from a file is shown whatever -q
			// says: the person who runs it should see what it does.
			terminal.WriteLinef(streams.err, recordedLineShown, output.EchoQuoted(earlier.path), earlier.recordedLine())
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	plan, err := cli.Build(ctx, opts, cli.Env{Stdin: stdin, Networks: m.networks, DNSPort: m.dnsPort})
	if err != nil {
		return fail(streams, err)
	}
	if plan.ListOnly {
		listTargets(streams, plan)
		return exitOK
	}
	if earlier != nil {
		if err := earlier.check(plan); err != nil {
			return fail(streams, err)
		}
	}
	if err := execute(ctx, plan, args, streams, m.finder, m.transport, earlier); err != nil {
		return fail(streams, err)
	}
	return exitOK
}

// resumed reads the scan a run continues and settles the command line of
// the run. A run that names targets of its own brings its own command line,
// which must describe the scan in the file (earlierScan.check). A run that
// names none repeats the command line recorded in the file, with whatever
// options it was given beside --resume added after it, so that a scan can
// be continued at another pace or with more said on the screen. Either way
// the command line returned no longer holds --resume, and it is the one the
// results of the run record, so that a scan stopped a second time is
// continued in the same way.
func resumed(opts *cli.Options) (*earlierScan, *cli.Options, []string, error) {
	earlier, err := loadEarlier(opts.Resume)
	if err != nil {
		return nil, nil, nil, err
	}
	if namesTargets(opts) {
		return earlier, opts, opts.Rest, nil
	}
	recorded, err := earlier.recordedArgs()
	if err != nil {
		return nil, nil, nil, err
	}
	args := append(recorded, opts.Rest...)
	both, err := cli.Parse(args)
	return earlier, both, args, err
}

// namesTargets reports whether a command line says what to scan: targets,
// a file of them, or the networks this machine is attached to.
func namesTargets(opts *cli.Options) bool {
	return len(opts.Targets) > 0 || len(opts.TargetFiles) > 0 || opts.LocalNetwork
}

// listInterfaces prints the interfaces of this machine and its routes
// (--iflist), and sends nothing.
func listInterfaces(streams stdio) int {
	interfaces, err := ifaces.Interfaces()
	if err != nil {
		return fail(streams, fmt.Errorf("the interfaces of this machine cannot be listed: %w", err))
	}
	routes, routesErr := ifaces.Routes()
	ifaces.Write(streams.out, streams.outPaint(), interfaces, routes, routesErr)
	return exitOK
}

// fail prints an error and returns the exit code for it: exitUsage for a
// mistake in the command line or a refused option, exitError otherwise.
//
// The message is one line, made safe for a terminal by the writer every
// line of the screen goes through (internal/terminal), and red where
// standard error is coloured. An error can repeat words a note has already
// printed (the reason a reading failed, the name of an interface), and the
// two lines then show them the same way.
func fail(streams stdio, err error) int {
	var usage *cli.UsageError
	var refused *cli.RefusedError
	terminal.WriteStyled(streams.err, streams.errPaint(), colour.Error, programName+": "+err.Error())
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
