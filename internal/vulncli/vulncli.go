// Package vulncli implements RaadMap's "vuln" command: updating the local
// vulnerability index, reporting its state, and looking a product and
// version up in it.
//
// The main program hands the words after "vuln" to Run:
//
//	if len(os.Args) > 1 && os.Args[1] == "vuln" {
//		os.Exit(vulncli.Run(ctx, os.Args[2:], os.Stdout, os.Stderr))
//	}
package vulncli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/sudo"
	"github.com/cortextrace/raadmap/internal/terminal"
	"github.com/cortextrace/raadmap/internal/vuln"
)

// Exit statuses.
const (
	// ExitOK: the command did what was asked.
	ExitOK = 0
	// ExitFailed: the command could not finish, or "status" found no index.
	ExitFailed = 1
	// ExitUsage: the command line was wrong.
	ExitUsage = 2
)

// Sub-command names.
const (
	commandUpdate = "update"
	commandStatus = "status"
	commandLookup = "lookup"
	commandHelp   = "help"
)

// usage is printed for "vuln help" and after a command-line mistake.
const usage = `Usage: raadmap vuln <command> [flags]

Commands:
  update   Download the public vulnerability data into the local index.
  status   Show when the index was built, from what, and what it covers.
  lookup   List the published vulnerabilities for a product and version.

Run "raadmap vuln <command> -h" for a command's flags.

The index lives in the directory given with -dir, or in the one named by
the RAADMAP_VULN_DIR environment variable, or in the user's cache
directory. Only "update" uses the network, and it sends nothing about any
target: it asks for the same list of products whatever has been scanned.
Matching is done on this machine.
`

// env carries what a command needs from its surroundings, so tests can
// replace each part.
type env struct {
	// stdout and stderr receive the command's output.
	stdout io.Writer
	stderr io.Writer
	// getenv reads an environment variable.
	getenv func(string) string
	// now reads the clock.
	now func() time.Time
	// endpoints are the addresses an update downloads from.
	endpoints vuln.Endpoints
	// euid returns the effective user id; nil means the process's own.
	euid func() int
	// colours decides when what is printed is coloured, as for the scan;
	// run sets it from the command line when it is nil.
	colours *terminal.Colours
}

// errorLine prints a line that reports an error on stderr, red where
// stderr is coloured, as the scan prints its errors.
func (e env) errorLine(format string, args ...any) {
	terminal.WriteStyled(e.stderr, e.colours.PaletteFor(e.stderr), colour.Error, fmt.Sprintf(format, args...))
}

// labelled prints a line on stdout that opens with a label, the label in
// the colour of a label where stdout is coloured.
func (e env) labelled(label, rest string) {
	terminal.WriteParts(e.stdout, e.colours.PaletteFor(e.stdout), terminal.Part{Style: colour.Label, Text: label}, terminal.Part{Text: rest})
}

// Run executes one "vuln" command. args are the words after "vuln": the
// command's name, then its flags and arguments. It writes results to stdout
// and progress, notices and errors to stderr, and returns the exit status.
//
// An interrupt (Ctrl-C) or a request to terminate ends the command cleanly:
// an update stops at once, leaves the index in place untouched and keeps
// what it had downloaded, so the next update continues from there.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runInterruptible(ctx, args, env{stdout: stdout, stderr: stderr, getenv: os.Getenv, now: time.Now, euid: os.Geteuid})
}

// underSudo reports whether the command runs as root on behalf of a user
// who ran it through sudo (see internal/sudo).
func (e env) underSudo() bool {
	euid := os.Geteuid
	if e.euid != nil {
		euid = e.euid
	}
	return sudo.Elevated(euid(), e.getenv)
}

// runInterruptible is run with an interrupt or a request to terminate
// turned into the cancellation of the command's context.
func runInterruptible(ctx context.Context, args []string, e env) int {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args, e)
}

// run is Run with its surroundings given.
func run(ctx context.Context, args []string, e env) int {
	if e.colours == nil {
		e.colours = terminal.NewColours(args)
	}
	if len(args) == 0 {
		terminal.WriteText(e.stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case commandUpdate:
		return e.update(ctx, args[1:])
	case commandStatus:
		return e.status(args[1:])
	case commandLookup:
		return e.lookup(args[1:])
	case commandHelp, "-h", "-help", "--help":
		terminal.WriteText(e.stdout, usage)
		return ExitOK
	default:
		e.errorLine("raadmap vuln: unknown command %s", output.EchoQuoted(args[0]))
		terminal.WriteLines(e.stderr, "")
		terminal.WriteText(e.stderr, usage)
		return ExitUsage
	}
}

// maxEchoLen bounds how much of a short word of the index is printed: an
// identifier, a severity, a date, the name of a source.
const maxEchoLen = 80

// newFlags returns a flag set for one command that reports mistakes on
// stderr and never exits the program itself.
func (e env) newFlags(command, synopsis, help string) *flag.FlagSet {
	fs := flag.NewFlagSet("raadmap vuln "+command, flag.ContinueOnError)
	// The flag package prints the list of flags, and a mistake in the
	// command line is printed to the same place (terminal.ParseFlags). Both
	// leave through the one writer, a line at a time.
	fs.SetOutput(terminal.NewLineWriter(e.stderr))
	e.colours.AddFlags(fs)
	fs.Usage = func() {
		terminal.WriteLinef(e.stderr, "Usage: raadmap vuln %s %s", command, synopsis)
		terminal.WriteLines(e.stderr, "")
		terminal.WriteText(e.stderr, help)
		terminal.WriteLines(e.stderr, "", "Flags:")
		fs.PrintDefaults()
	}
	return fs
}

// parse reads a command's flags. It returns the exit status to stop with,
// and false when the command should go on. A mistake has been printed by
// then, with the word at fault repeated as every command repeats one
// (terminal.ParseFlags), red where stderr is coloured.
func (e env) parse(fs *flag.FlagSet, args []string) (int, bool) {
	switch err := terminal.ParseFlags(fs, args, func(line string) { e.errorLine("%s", line) }); {
	case err == nil:
		return 0, false
	case errors.Is(err, flag.ErrHelp):
		return ExitOK, true
	default:
		return ExitUsage, true
	}
}

// indexDir resolves the directory of the index, for the update that builds
// it and for the commands that read it alike: the -dir flag, then the
// environment, then the user's cache directory.
func (e env) indexDir(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if dir := e.getenv(vuln.DirEnv); dir != "" {
		return dir, nil
	}
	return vuln.DefaultDir()
}

// table loads the product identifier table: the built-in one, or the one
// in a database directory given with -db.
func table(dbDir string) (*cpe.Table, error) {
	if dbDir == "" {
		return cpe.Default()
	}
	return cpe.Load(os.DirFS(dbDir))
}

// fail prints an error and returns ExitFailed.
func (e env) fail(err error) int {
	e.errorLine("raadmap vuln: %v", err)
	return ExitFailed
}

// Flag descriptions shared by the commands.
const (
	dirFlagHelp = "index directory (default: $RAADMAP_VULN_DIR, or the user's cache directory)"
	dbFlagHelp  = "read the product identifier table (cpe.yaml) from this database directory instead of the built-in one"
)
