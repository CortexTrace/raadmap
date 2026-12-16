package targets

import (
	"context"
	"strings"
	"testing"
)

// This file checks that the one way the target parser uses the real
// network, the question to the system's resolver about a host name, asks
// the guard that keeps the tests off it (internal/realnet). Nothing here
// asks a server: each call is stopped first, which is what the test proves.

// stoppedBy runs call and returns the message it was stopped with, or ""
// when it returned.
func stoppedBy(call func()) (message string) {
	defer func() {
		if stopped := recover(); stopped != nil {
			message, _ = stopped.(string)
		}
	}()
	call()
	return ""
}

// TestTheSystemResolverIsGuarded parses host names with a Parser as a real
// run makes it, with no resolver of a test's own, in each family. Every
// name but localhost stops the program with a message that names it, so a
// test that forgot its scripted resolver cannot ask a server about a name.
func TestTheSystemResolverIsGuarded(t *testing.T) {
	ctx := context.Background()
	for _, family := range []Family{FamilyAny, FamilyIPv4, FamilyIPv6} {
		real := Parser{Family: family}
		for _, name := range []string{"example.test", "printer.local", "localhost.example.test"} {
			message := stoppedBy(func() { _, _ = real.Parse(ctx, []string{name}) })
			if !strings.Contains(message, "targets: the system's resolver") || !strings.Contains(message, `"`+name+`"`) {
				t.Errorf("resolving %s was not stopped by the guard (it said %q)", name, message)
			}
		}
	}
}

// TestLocalhostMayBeResolvedByTheSystem checks the other answer: the
// system's resolver may be asked about localhost, which every system
// answers from its own files. What it answers is the machine's business,
// but every address it gives must be a loopback one.
func TestLocalhostMayBeResolvedByTheSystem(t *testing.T) {
	var found []Target
	message := stoppedBy(func() { found, _ = Parser{}.Parse(context.Background(), []string{"localhost"}) })
	if message != "" {
		t.Fatalf("resolving localhost was stopped: %s", message)
	}
	for _, target := range found {
		if !target.Addr.IsLoopback() {
			t.Errorf("localhost resolved to %s, which is not a loopback address", target.Addr)
		}
	}
}
