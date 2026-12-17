// A certificate whose serial number is negative is read rather than
// refused: many devices, and Samba's own certificate, carry one, and RaadMap
// reads a certificate to describe it, not to trust it.

//go:debug x509negativeserial=1

// Command observe is RaadMap's fingerprint collector. It starts a service
// image in a throwaway container bound to 127.0.0.1, runs RaadMap's probes
// against it (on a port industrial controllers or raw printers use, only the
// greeting wait and that port's own probes unless -probe-fragile-ports is
// given), and writes an observation file holding the service's answers,
// the current database's matches and draft fingerprints whose source is the
// exact image digest. The container is always removed afterwards. With
// -address it starts nothing and observes a service the user already runs,
// for example on an isolated Docker network the collector is run inside.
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
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/cortextrace/raadmap/db"
	"github.com/cortextrace/raadmap/internal/fingerprint"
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
// digestMarker separates an image's name and tag from its digest.
const digestMarker = "@sha256:"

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
	// udp observes a UDP service: the port is published for UDP and asked
	// with RaadMap's UDP requests.
	udp bool
	// probeFragile sends every probe to a fragile port (probe.Fragile), as
	// --probe-fragile-ports does for a scan. Without it a service on such a
	// port is observed with its greeting and its own protocol's probes only.
	probeFragile bool
	// network is a Docker network of the user's own to attach the
	// container to, beside the loopback port it is observed through.
	network string
	// caps are the Linux capabilities the container is given.
	caps multiFlag
	// address, when set, is where a service the user has already started
	// is listening: no container is started, and image and version record
	// what the user says runs there.
	address string
	version string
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
	fs.BoolVar(&c.probeFragile, "probe-fragile-ports", false, "send every probe even when -port is one industrial controllers or raw printers use; without it such a service hears only its greeting wait and its own protocol, as in a scan")
	fs.BoolVar(&c.udp, "udp", false, "observe a UDP service: publish the port for UDP and send RaadMap's UDP requests for it")
	fs.StringVar(&c.network, "network", "", "Docker network of your own to attach the container to; the service is still observed through a loopback port")
	fs.Var(&c.caps, "cap", "Linux capability the container needs, for example NET_ADMIN (repeatable)")
	fs.StringVar(&c.address, "address", "", "observe the service already running at this ADDRESS:PORT and start no container: a service on an isolated network the collector runs inside, or a UDP service that answers from another port than it was asked on, which cannot be observed through a published port. -image then names the pinned image it was started from, with its digest, the arguments the command it was started with, and -port the port number that chooses the probes")
	fs.StringVar(&c.version, "version", "", "with -address: the product's own version line, since no container is there to ask")
	fs.IntVar(&c.keep, "keep", defaultKeepBytes, "bytes of each answer to keep in the observation; raise it when a page's title lies further in")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	c.cmd = fs.Args()
	switch {
	case c.image == "" || c.port <= 0 || c.family == "":
		return c, errors.New("-image, -port and -family are required")
	case c.address == "" && !namePattern.MatchString(c.name):
		return c, fmt.Errorf("-name must match %s", namePattern)
	case c.address != "" && !strings.Contains(c.image, digestMarker):
		return c, errors.New("-address needs an -image pinned by its digest (name:tag@sha256:...)")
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
	if c.address != "" && c.udp {
		return observeUDP(ctx, d, c, "", c.image, c.address, stdout)
	}
	if c.address != "" {
		return observeTCP(ctx, d, c, "", c.image, c.address, stdout)
	}
	ref, err := d.ensureImage(ctx, c.image, c.pull, c.platform)
	if err != nil {
		return err
	}
	name := containerPrefix + c.name
	if err := d.start(ctx, name, c); err != nil {
		return err
	}
	defer d.remove(name)
	address, err := d.publishedAddress(ctx, name, c.port, c.transport())
	if err != nil {
		return err
	}
	terminal.WriteLinef(stderr, "observe: %s (%s) listening on %s", name, ref, address)
	if c.udp {
		return observeUDP(ctx, d, c, name, ref, address, stdout)
	}
	return observeTCP(ctx, d, c, name, ref, address, stdout)
}

// observeTCP records how a TCP service at address answers every probe. name
// is the container the collector started, or empty for a service the user
// runs (-address), whose version then comes from -version.
func observeTCP(ctx context.Context, d docker, c config, name, ref, address string, stdout io.Writer) error {
	ident, err := identifier(c.probeFragile)
	if err != nil {
		return err
	}
	host, port, err := splitAddress(address)
	if err != nil {
		return err
	}
	target := scan.ProbeTarget(host, port, "")
	// The service is reached through a published port, but it listens on
	// c.port inside the container, and that is the port its protocol is
	// registered for. The probes sent only to their protocol's own port
	// (probe.Probe.HintOnly) choose by it.
	target.Port = c.port
	result, err := waitForAnswers(ctx, ident, target, c.readyTimeout, c.settle)
	if err != nil {
		return err
	}
	version := firstLineCleaned(c.version)
	if c.versionCmd != "" && name != "" {
		version = d.execFirstLine(ctx, name, c.versionCmd)
	}
	obs := buildObservation(c, ref, version, result, ident.DB)
	return writeObservation(c.out, obs, stdout)
}

// transport is the transport of the observed port, as Docker names it.
func (c config) transport() string {
	if c.udp {
		return "udp"
	}
	return "tcp"
}

// observeUDP records how a UDP service answers each of RaadMap's requests
// for its port. The service is asked until it answers one of them, then
// once more after the settling delay.
func observeUDP(ctx context.Context, d docker, c config, name, ref, address string, stdout io.Writer) error {
	fdb, err := db.Load()
	if err != nil {
		return err
	}
	published, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	// The requests are chosen by the service's own port, which the
	// published loopback port stands in for.
	answers, err := waitForDatagrams(ctx, published, c, fdb)
	if err != nil {
		return err
	}
	version := firstLineCleaned(c.version)
	if c.versionCmd != "" && name != "" {
		version = d.execFirstLine(ctx, name, c.versionCmd)
	}
	obs := buildObservation(c, ref, version, scan.Identification{Responses: answers, Port: c.port}, fdb)
	return writeObservation(c.out, obs, stdout)
}

// waitForDatagrams asks the UDP service until it answers, waits the
// settling delay and returns the answers of one more asking.
func waitForDatagrams(ctx context.Context, published netip.AddrPort, c config, fdb *fingerprint.DB) ([]probe.Response, error) {
	deadline := time.Now().Add(c.readyTimeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(scan.AskUDPAs(ctx, published, c.port, probeTimeout, fdb)) > 0 {
			if err := sleep(ctx, c.settle); err != nil {
				return nil, err
			}
			return scan.AskUDPAs(ctx, published, c.port, probeTimeout, fdb), nil
		}
		time.Sleep(readyPollInterval)
	}
	return nil, fmt.Errorf("service did not answer within %s", c.readyTimeout)
}

// identifier builds an exhaustive identifier over the built-in database.
// probeFragile lets it send every probe to a fragile port as well.
func identifier(probeFragile bool) (*scan.Identifier, error) {
	fdb, err := db.Load()
	if err != nil {
		return nil, err
	}
	runner := probe.NewRunner(probe.Config{
		Timeout:      probeTimeout,
		GreetingWait: greetingWait,
		UserAgent:    probe.DefaultUserAgent,
	})
	return &scan.Identifier{Runner: runner, DB: fdb, Exhaustive: true, ProbeFragilePorts: probeFragile}, nil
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
