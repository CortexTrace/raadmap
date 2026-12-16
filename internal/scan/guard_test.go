package scan

import (
	"context"
	"strings"
	"testing"
	"time"
)

// This file checks that the two ways the scan uses the real network ask
// the guard that keeps the tests off it (internal/realnet): the connection
// and the question to the system's resolver. Nothing here sends: each call
// is stopped first, which is what the test proves.

// notLoopbackPeers lists addresses of the kinds a scripted machine uses,
// each with a port, as the scanner hands them to its dialler.
var notLoopbackPeers = []string{
	"192.0.2.7:80",          // reserved for documentation
	"192.168.1.5:22",        // private
	"[fd00:db8::5]:443",     // unique local
	"[2001:db8::5]:443",     // public, reserved for documentation
	"[fe80::1%en0]:22",      // link-local, with its interface
	"[::ffff:192.0.2.7]:80", // an IPv4 address written as IPv6
}

// notLoopbackAddresses lists such addresses alone, as the scanner hands
// them to its resolver.
var notLoopbackAddresses = []string{"192.0.2.7", "192.168.1.5", "fd00:db8::5", "2001:db8::5"}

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

// TestEveryWayOutOfTheScanIsGuarded takes a Scanner as a real run makes it
// (New, with no dialler and no resolver of a test's own) and checks that
// its connection and its reverse lookup are each stopped for an address
// that is not this machine's. A scan of a scripted machine's addresses
// therefore cannot leave a test through the real engine.
func TestEveryWayOutOfTheScanIsGuarded(t *testing.T) {
	ctx := context.Background()
	real, err := New(Config{Rate: testRate, Concurrency: 1, ConnectTimeout: time.Second, ProbeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range notLoopbackPeers {
		message := stoppedBy(func() {
			if conn, err := real.dialTCP(ctx, peer, time.Millisecond); err == nil {
				conn.Close()
			}
		})
		if !strings.Contains(message, "scan: a connection") {
			t.Errorf("a connection to %s was not stopped by the guard (it said %q)", peer, message)
		}
	}
	for _, addr := range notLoopbackAddresses {
		message := stoppedBy(func() { _, _ = real.cfg.Resolver.LookupAddr(ctx, addr) })
		if !strings.Contains(message, "scan: the system's resolver") || !strings.Contains(message, addr) {
			t.Errorf("a reverse lookup of %s was not stopped by the guard (it said %q)", addr, message)
		}
	}
}

// TestTheScanMayAskAboutLoopback checks the other answer: the system's
// resolver may be asked about a loopback address, as a scan of this machine
// does. What it answers is the machine's business; that it was asked
// without the program being stopped is the test.
func TestTheScanMayAskAboutLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, addr := range []string{"127.0.0.1", "::1"} {
		if message := stoppedBy(func() { _, _ = systemReverse{}.LookupAddr(ctx, addr) }); message != "" {
			t.Errorf("a reverse lookup of %s was stopped: %s", addr, message)
		}
	}
}
