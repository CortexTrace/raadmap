package main

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/cli"
)

// timeZero is a fixed start time for reports built in tests.
var timeZero = time.Date(2026, time.December, 15, 0, 0, 0, 0, time.UTC)

// itoa writes a port number as text.
func itoa(n int) string { return strconv.Itoa(n) }

// failingWriter fails every write.
type failingWriter struct{}

// Write always fails.
func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

// plan parses a command line and plans it, as run does before it scans.
func plan(t *testing.T, args ...string) *cli.Plan {
	t.Helper()
	opts, err := cli.Parse(args)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	p, err := cli.Build(context.Background(), opts, cli.Env{})
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return p
}
