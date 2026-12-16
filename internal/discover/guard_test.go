package discover

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// This file checks that every way the discovery engine uses the real
// network asks the guard that keeps the tests off it (internal/realnet).
// Nothing here sends: each call is stopped before a socket is used, which
// is what the test proves.

// notLoopback lists addresses of the kinds a scripted machine uses, and the
// group every IPv6 node listens to. None is this machine's, and none may be
// reached by a test.
var notLoopback = []string{
	"192.0.2.7",     // reserved for documentation
	"192.168.1.5",   // private
	"169.254.10.20", // link-local
	"fe80::1",       // link-local, on no interface
	"fd00:db8::5",   // unique local
	"2001:db8::5",   // public, reserved for documentation
	"ff02::1",       // every node on a link, on no interface
}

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

// TestEveryWayOutOfDiscoveryIsGuarded takes the two ways the engine sends,
// as a real run wires them (New): the empty datagram and the echo request,
// which carries the request to one device and the one to a group alike. Each
// is stopped for an address that is not this machine's, so a sweep of a
// scripted machine's addresses cannot leave a test through the real engine.
func TestEveryWayOutOfDiscoveryIsGuarded(t *testing.T) {
	ctx := context.Background()
	real := New(Config{})
	defer real.Close()
	for _, text := range notLoopback {
		addr := netip.MustParseAddr(text)
		ways := map[string]func(){
			"a datagram": func() { real.knock(ctx, addr, discardPort, loopbackWait) },
			// The guard is asked before the socket is touched, so none is
			// needed to show that it is asked.
			"an echo request": func() { _ = send(nil, nil, addr) },
		}
		for way, call := range ways {
			if message := stoppedBy(call); !strings.Contains(message, way) || !strings.Contains(message, addr.String()) {
				t.Errorf("%s for %s was not stopped by the guard (it said %q)", way, text, message)
			}
		}
	}
}
