package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// containerPrefix marks every container the collector creates, so they can
// be found and removed without touching anything else on the host.
const containerPrefix = "raadmap-fp-"

// loopback is the only address the collector publishes ports on.
const loopback = "127.0.0.1"

// removeTimeout bounds the clean-up, which runs even after cancellation.
const removeTimeout = 30 * time.Second

// docker drives the Docker command-line client.
type docker struct{}

// run executes a docker command and returns its standard output.
func (docker) run(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, dockerTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// ensureImage makes sure the image is present (pulling only when allowed)
// and returns "repository:tag@sha256:...".
func (d docker) ensureImage(ctx context.Context, image string, pull bool, platform string) (string, error) {
	if _, err := d.run(ctx, "image", "inspect", image); err != nil {
		if !pull {
			return "", fmt.Errorf("image %s is not present; pass -pull to fetch it", image)
		}
		args := []string{"pull"}
		if platform != "" {
			args = append(args, "--platform", platform)
		}
		if _, err := d.run(ctx, append(args, image)...); err != nil {
			return "", err
		}
	}
	raw, err := d.run(ctx, "image", "inspect", "--format", "{{json .RepoDigests}}", image)
	if err != nil {
		return "", err
	}
	var digests []string
	if err := json.Unmarshal([]byte(raw), &digests); err != nil {
		return "", fmt.Errorf("reading digests of %s: %w", image, err)
	}
	repo := repository(image)
	for _, rd := range digests {
		if r, digest, ok := strings.Cut(rd, "@"); ok && r == repo {
			return image + "@" + digest, nil
		}
	}
	return "", fmt.Errorf("image %s has no registry digest; observe a pulled image, not a local build", image)
}

// repository strips the tag from "repo:tag", keeping a registry port.
func repository(image string) string {
	slash := strings.LastIndex(image, "/")
	if colon := strings.LastIndex(image, ":"); colon > slash {
		return image[:colon]
	}
	return image
}

// start runs the container detached, publishing the service port on an
// ephemeral loopback port only.
func (d docker) start(ctx context.Context, name string, c config) error {
	args := []string{"run", "-d", "--name", name,
		"--label", "raadmap.observe=1",
		"-p", fmt.Sprintf("%s::%d/%s", loopback, c.port, c.transport())}
	if c.network != "" {
		args = append(args, "--network", c.network)
	}
	for _, capability := range c.caps {
		args = append(args, "--cap-add", capability)
	}
	if c.platform != "" {
		args = append(args, "--platform", c.platform)
	}
	for _, e := range c.env {
		args = append(args, "-e", e)
	}
	for _, m := range c.mounts {
		args = append(args, "-v", m+":ro")
	}
	args = append(args, c.image)
	args = append(args, c.cmd...)
	_, err := d.run(ctx, args...)
	if err != nil {
		d.remove(name)
	}
	return err
}

// remove force-removes the named container. It only ever acts on names
// that carry the collector's prefix.
func (d docker) remove(name string) {
	if !strings.HasPrefix(name, containerPrefix) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
	defer cancel()
	_, _ = d.run(ctx, "rm", "-f", "-v", name)
}

// publishedAddress returns the loopback address Docker mapped the port to,
// refusing anything that is not 127.0.0.1.
func (d docker) publishedAddress(ctx context.Context, name string, port int, transport string) (string, error) {
	out, err := d.run(ctx, "port", name, fmt.Sprintf("%d/%s", port, transport))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		host, _, err := net.SplitHostPort(strings.TrimSpace(line))
		if err == nil && host == loopback {
			return strings.TrimSpace(line), nil
		}
	}
	return "", errors.New("container port is not published on 127.0.0.1; refusing to probe")
}

// maxVersionLineRunes bounds the line a product prints about its own
// version: longer than any real one, short enough for a record.
const maxVersionLineRunes = 255

// execFirstLine runs a command inside the container and returns the first
// line of its output, which records the product's own version string. The
// line is what a program in the container printed, so it is cleaned and
// bounded like any text a service sent before it is kept.
func (d docker) execFirstLine(ctx context.Context, name, command string) string {
	out, err := d.run(ctx, "exec", name, "sh", "-c", command)
	if err != nil {
		return ""
	}
	return firstLineCleaned(out)
}

// firstLineCleaned returns the first line of what a command printed, with
// every character that does not print taken out and the rest bounded.
func firstLineCleaned(out string) string {
	line, _, _ := strings.Cut(out, "\n")
	return safetext.Clean(line, maxVersionLineRunes)
}

// splitAddress parses "127.0.0.1:port".
func splitAddress(address string) (string, int, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portText)
	return host, port, err
}
