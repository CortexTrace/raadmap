package names

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// This file checks that every way this package uses the real network asks
// the guard that keeps the tests off it (internal/realnet). Nothing here
// sends: each call is stopped before it opens a socket, which is what the
// test proves.

// notLoopback lists addresses of the kinds a scripted machine uses. None is
// this machine's, and none may be reached by a test.
var notLoopback = []string{
	"192.0.2.7",        // reserved for documentation
	"192.168.1.5",      // private
	"203.0.113.9",      // public, reserved for documentation
	"169.254.10.20",    // link-local
	"fe80::1%en0",      // link-local, with its interface
	"fd00:db8::5",      // unique local
	"2001:db8::5",      // public, reserved for documentation
	"::ffff:192.0.2.7", // an IPv4 address written as IPv6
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

// TestEveryWayOutIsGuarded takes each of the three ways this package uses
// the real network (the datagram, the system's resolver and the HTTP
// request for a description) with a Resolver as a real run makes it, and
// checks that each is stopped for an address that is not a loopback one.
// A lookup of a scripted machine's address therefore cannot leave a test,
// whichever source it was about to ask.
func TestEveryWayOutIsGuarded(t *testing.T) {
	ctx := context.Background()
	real := new(Resolver)
	for _, text := range notLoopback {
		addr := netip.MustParseAddr(text)
		ways := map[string]func(){
			"a datagram": func() {
				_ = ask(ctx, question{peer: netip.AddrPortFrom(addr, mdnsPort), wait: testWait}, func([]byte) bool { return true })
			},
			"the system's resolver": func() { real.reverse(ctx, addr) },
			"an HTTP request": func() {
				real.describe(ctx, &url.URL{Scheme: descriptionScheme, Host: netip.AddrPortFrom(addr, defaultHTTPPort).String(), Path: "/"})
			},
		}
		for way, call := range ways {
			if message := stoppedBy(call); !strings.Contains(message, way) {
				t.Errorf("%s for %s was not stopped by the guard (it said %q)", way, text, message)
			}
		}
	}
}
