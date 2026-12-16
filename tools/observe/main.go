// Command observe is RaadMap's fingerprint collector. It starts a service
// image in a throwaway container bound to 127.0.0.1, runs RaadMap's probes
// against it, and writes an observation file holding the service's answers,
// the current database's matches and draft fingerprints whose source is the
// exact image digest. The container is always removed afterwards.
//
// Example:
//
//	go run ./tools/observe -image redis:7-alpine -name redis7 -port 6379 \
//	    -family redis -version-cmd "redis-server --version"
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/terminal"
)

// Collector timing.
const (
	defaultReadyTimeout = 90 * time.Second
	readyPollInterval   = time.Second
	defaultSettleDelay  = 2 * time.Second
	maxSettleDelay      = 10 * time.Minute
	probeTimeout        = 3 * time.Second
	greetingWait        = 2 * time.Second
	dockerTimeout       = 5 * time.Minute
)

// namePattern restricts container name suffixes to safe characters.
var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,40}$`)

// multiFlag collects a repeated string flag.
type multiFlag []string

// String renders the values collected so far, as flag.Value requires.
func (m *multiFlag) String() string { return strings.Join(*m, ",") }

// Set adds one more value each time the flag is given.
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// config is the parsed command line.
type config struct {
	image        string
	name         string
	port         int
	family       string
	env          multiFlag
	mounts       multiFlag
	cmd          []string
	versionCmd   string
	readyTimeout time.Duration
	settle       time.Duration
	out          string
	pull         bool
	platform     string
	keep         int
}

// Exit statuses of the collector.
const (
	exitDone    = 0
	exitFailed  = 1
	exitMisused = 2
)

// main runs the collector on the streams of the process. Every line it
// prints leaves through the one writer that makes a line safe for a
// terminal (internal/terminal): an error can repeat what a container or
// the image tool said, which the collector did not write.
func main() {
	stdout, stderr := os.Stdout, os.Stderr
	cfg, err := parse(os.Args[1:], stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(exitDone)
		}
		terminal.WriteLinef(stderr, "observe: %v", err)
		os.Exit(exitMisused)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := observe(ctx, cfg, stdout, stderr); err != nil {
		terminal.WriteLinef(stderr, "observe: %v", err)
		stop()
		os.Exit(exitFailed)
	}
}

// parse reads and checks the flags. Arguments after the flags are the
// container command. What the flag package prints, a mistake in the command
// line or the list of the flags, goes to stderr a line at a time through
// the one writer.
func parse(args []string, stderr io.Writer) (config, error) {
	var c config
	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	lines := terminal.NewLineWriter(stderr)
	defer lines.Close()
	fs.SetOutput(lines)
	fs.StringVar(&c.image, "image", "", "image and tag to observe, for example redis:7-alpine")
	fs.StringVar(&c.name, "name", "", "container name suffix; the container is called raadmap-fp-<name>")
	fs.IntVar(&c.port, "port", 0, "the service's port inside the container")
	fs.StringVar(&c.family, "family", "", "database family the observation belongs to")
	fs.Var(&c.env, "env", "KEY=VALUE environment for the container (repeatable)")
	fs.Var(&c.mounts, "mount", "HOST_DIR:CONTAINER_DIR bind mount, always read-only (repeatable)")
	fs.StringVar(&c.versionCmd, "version-cmd", "", "command run inside the container to record the real product version")
	fs.DurationVar(&c.readyTimeout, "ready", defaultReadyTimeout, "how long to wait for the service to answer")
	fs.DurationVar(&c.settle, "settle", defaultSettleDelay, "how long to wait after the service first answers before the observation is taken; raise it for an application that shows a starting-up page first")
	fs.StringVar(&c.out, "out", "", "observation file to write (default stdout)")
	fs.BoolVar(&c.pull, "pull", false, "pull the image if it is not present")
	fs.StringVar(&c.platform, "platform", "", "image platform, for example linux/amd64 for an image published for one architecture only")
	fs.IntVar(&c.keep, "keep", defaultKeepBytes, "bytes of each answer to keep in the observation; raise it when a page's title lies further in")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	c.cmd = fs.Args()
	switch {
	case c.image == "" || c.port <= 0 || c.family == "":
		return c, errors.New("-image, -port and -family are required")
	case !namePattern.MatchString(c.name):
		return c, fmt.Errorf("-name must match %s", namePattern)
	case c.keep < 1 || c.keep > probe.MaxResponseBytes:
		return c, fmt.Errorf("-keep must be between 1 and %d", probe.MaxResponseBytes)
	case c.settle < 0 || c.settle > maxSettleDelay:
		return c, fmt.Errorf("-settle must be between 0 and %s", maxSettleDelay)
	}
	return c, nil
}

// observe runs the whole collection for one image. The observation goes to
// the file the command line names, or to stdout; what the collector says
// while it works goes to stderr.
func observe(ctx context.Context, c config, stdout, stderr io.Writer) error {
	d := docker{}
	ref, err := d.ensureImage(ctx, c.image, c.pull, c.platform)
	if err != nil {
		return err
	}
	name := containerPrefix + c.name
	if err := d.start(ctx, name, c); err != nil {
		return err
	}
	defer d.remove(name)
	address, err := d.publishedAddress(ctx, name, c.port)
	if err != nil {
		return err
	}
	terminal.WriteLinef(stderr, "observe: %s (%s) listening on %s", name, ref, address)

	ident, err := identifier()
	if err != nil {
		return err
	}
	host, port, err := splitAddress(address)
	if err != nil {
		return err
	}
	target := scan.ProbeTarget(host, port, "")
	result, err := waitForAnswers(ctx, ident, target, c.readyTimeout, c.settle)
	if err != nil {
		return err
	}
	version := ""
	if c.versionCmd != "" {
		version = d.execFirstLine(ctx, name, c.versionCmd)
	}
	obs := buildObservation(c, ref, version, result, ident.DB)
	return writeObservation(c.out, obs, stdout)
}

// identifier builds an exhaustive identifier over the built-in database.
func identifier() (*scan.Identifier, error) {
	fdb, err := db.Load()
	if err != nil {
		return nil, err
	}
	runner := probe.NewRunner(probe.Config{
		Timeout:      probeTimeout,
		GreetingWait: greetingWait,
		UserAgent:    probe.DefaultUserAgent,
	})
	return &scan.Identifier{Runner: runner, DB: fdb, Exhaustive: true}, nil
}

// waitForAnswers polls until the service answers any probe, lets it settle
// for the given time, then takes the observation that is recorded.
func waitForAnswers(ctx context.Context, ident *scan.Identifier, t probe.Target, timeout, settle time.Duration) (scan.Identification, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return scan.Identification{}, ctx.Err()
		}
		if answered(ident.Identify(ctx, t)) {
			if err := sleep(ctx, settle); err != nil {
				return scan.Identification{}, err
			}
			return ident.Identify(ctx, t), nil
		}
		time.Sleep(readyPollInterval)
	}
	return scan.Identification{}, fmt.Errorf("service did not answer within %s", timeout)
}

// sleep waits for d, or returns early with the context's error when the
// collector is interrupted.
func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// answered reports whether any probe drew a reply or TLS completed.
func answered(id scan.Identification) bool {
	if id.TLS != nil {
		return true
	}
	for _, r := range id.Responses {
		if len(r.Data) > 0 {
			return true
		}
	}
	return false
}

// writeObservation writes the observation as YAML to the file at path, or
// to stdout when no file is named.
func writeObservation(path string, obs observation, stdout io.Writer) error {
	w := stdout
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	return obs.write(w)
}
