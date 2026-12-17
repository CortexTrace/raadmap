package maker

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
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/sudo"
	"github.com/cortextrace/raadmap/internal/terminal"
)

// Exit statuses of the "vendor" command.
const (
	// ExitOK: the command did what was asked.
	ExitOK = 0
	// ExitFailed: the command could not finish, or "status" found no copy.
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

// usage is printed for "vendor help" and after a command-line mistake.
const usage = `Usage: raadmap vendor <command> [flags]

Commands:
  update   Download the IEEE's public lists of hardware address blocks.
  status   Show when the local copy was downloaded and what it holds.
  lookup   Name the maker of one or more hardware addresses.

Run "raadmap vendor <command> -h" for a command's flags.

The first half of a network device's hardware address names its maker, in
lists the IEEE Registration Authority publishes. RaadMap does not carry
those lists: "update" downloads them from the IEEE, and only when you run
it. The copy lives in the directory given with -dir, or in the one named
by the RAADMAP_VENDOR_DIR environment variable, or in your cache
directory. Lookups, and every scan, read that copy and send nothing.
`

// dirFlagHelp describes the -dir flag every command takes.
const dirFlagHelp = "directory of the local copy (default: $RAADMAP_VENDOR_DIR, or the user's cache directory)"

// stampLayout is how a time is printed.
const stampLayout = "2006-01-02 15:04:05 UTC"

// command carries what a sub-command needs from its surroundings, so
// tests can replace each part.
type command struct {
	// stdout and stderr receive the command's output.
	stdout io.Writer
	stderr io.Writer
	// getenv reads an environment variable.
	getenv func(string) string
	// now reads the clock.
	now func() time.Time
	// registries are the listings an update downloads; nil means the
	// IEEE's.
	registries []Registry
	// sleep replaces an update's waits in tests; nil means real waits.
	sleep func(ctx context.Context, d time.Duration) error
	// euid returns the effective user id; nil means the process's own.
	euid func() int
	// colours decides when what is printed is coloured, as for the scan;
	// run sets it from the command line when it is nil.
	colours *terminal.Colours
}

// errorLine prints a line that reports an error on stderr, red where
// stderr is coloured, as the scan prints its errors.
func (c command) errorLine(format string, args ...any) {
	terminal.WriteStyled(c.stderr, c.colours.PaletteFor(c.stderr), colour.Error, fmt.Sprintf(format, args...))
}

// labelled prints a line on stdout that opens with a label, the label in
// the colour of a label where stdout is coloured.
func (c command) labelled(label, rest string) {
	terminal.WriteParts(c.stdout, c.colours.PaletteFor(c.stdout), terminal.Part{Style: colour.Label, Text: label}, terminal.Part{Text: rest})
}

// Run executes one "vendor" command. args are the words after "vendor":
// the command's name, then its flags and arguments. It writes results to
// stdout and progress and errors to stderr, and returns the exit status.
// The main program calls it as it calls the "vuln" command:
//
//	if len(os.Args) > 1 && os.Args[1] == "vendor" {
//		os.Exit(vendor.Run(ctx, os.Args[2:], os.Stdout, os.Stderr))
//	}
//
// An interrupt (Ctrl-C) or a request to terminate ends an update at once
// and leaves the copy in place untouched.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return command{stdout: stdout, stderr: stderr, getenv: os.Getenv, now: time.Now, euid: os.Geteuid}.run(ctx, args)
}

// underSudo reports whether the command runs as root on behalf of a user
// who ran it through sudo (see internal/sudo).
func (c command) underSudo() bool {
	euid := os.Geteuid
	if c.euid != nil {
		euid = c.euid
	}
	return sudo.Elevated(euid(), c.getenv)
}

// run is Run with its surroundings given.
func (c command) run(ctx context.Context, args []string) int {
	if c.colours == nil {
		c.colours = terminal.NewColours(args)
	}
	if len(args) == 0 {
		terminal.WriteText(c.stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case commandUpdate:
		return c.update(ctx, args[1:])
	case commandStatus:
		return c.status(args[1:])
	case commandLookup:
		return c.lookup(args[1:])
	case commandHelp, "-h", "-help", "--help":
		terminal.WriteText(c.stdout, usage)
		return ExitOK
	default:
		c.errorLine("raadmap vendor: unknown command %s", output.EchoQuoted(args[0]))
		terminal.WriteLines(c.stderr, "")
		terminal.WriteText(c.stderr, usage)
		return ExitUsage
	}
}

// newFlags returns a flag set for one command that reports mistakes on
// stderr and never exits the program itself.
func (c command) newFlags(name, synopsis, help string) *flag.FlagSet {
	fs := flag.NewFlagSet("raadmap vendor "+name, flag.ContinueOnError)
	// The flag package prints the list of flags, and a mistake in the
	// command line is printed to the same place (terminal.ParseFlags). Both
	// leave through the one writer, a line at a time.
	fs.SetOutput(terminal.NewLineWriter(c.stderr))
	c.colours.AddFlags(fs)
	fs.Usage = func() {
		terminal.WriteLinef(c.stderr, "Usage: raadmap vendor %s %s", name, synopsis)
		terminal.WriteLines(c.stderr, "")
		terminal.WriteText(c.stderr, help)
		terminal.WriteLines(c.stderr, "", "Flags:")
		fs.PrintDefaults()
	}
	return fs
}

// parse reads a command's flags. It returns the exit status to stop with,
// and false when the command should go on. A mistake has been printed by
// then, with the word at fault repeated as every command repeats one
// (terminal.ParseFlags), red where stderr is coloured.
func (c command) parse(fs *flag.FlagSet, args []string) (int, bool) {
	switch err := terminal.ParseFlags(fs, args, func(line string) { c.errorLine("%s", line) }); {
	case err == nil:
		return 0, false
	case errors.Is(err, flag.ErrHelp):
		return ExitOK, true
	default:
		return ExitUsage, true
	}
}

// copyDir resolves the directory of the local copy: the -dir flag, then
// the environment, then the user's cache directory.
func (c command) copyDir(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if dir := c.getenv(DirEnv); dir != "" {
		return dir, nil
	}
	return DefaultDir()
}

// fail prints an error and returns ExitFailed.
func (c command) fail(err error) int {
	c.errorLine("raadmap vendor: %v", err)
	return ExitFailed
}

// stamp prints a time in UTC.
func stamp(t time.Time) string {
	return t.UTC().Format(stampLayout)
}

// plural prints a count with its noun, adding "s" unless the count is one.
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
