package realnet

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

// This file checks the rule that keeps the tests off the network. Nothing
// here sends: the guard stops a call before a socket is opened, which is
// what the tests of each package that asks it go on to prove.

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
	"ff02::1",          // the group of every node on a link
	"224.0.0.251",      // a multicast group
	"255.255.255.255",  // the broadcast address
	"0.0.0.0",          // no address at all
	"::ffff:192.0.2.7", // an IPv4 address written as IPv6
}

// loopback lists addresses of this machine alone, written each way.
var loopback = []string{"127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"}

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

// TestATestMayReachLoopbackOnly checks the rule itself: in a program built
// by "go test" a loopback address passes, written either way, and every
// other address stops the program with a message that names it and the way
// out that was about to be taken.
func TestATestMayReachLoopbackOnly(t *testing.T) {
	for _, text := range loopback {
		if message := stoppedBy(func() { MayReach("a datagram", netip.MustParseAddr(text)) }); message != "" {
			t.Errorf("%s is a loopback address and was refused: %s", text, message)
		}
	}
	for _, text := range notLoopback {
		addr := netip.MustParseAddr(text)
		message := stoppedBy(func() { MayReach("a datagram", addr) })
		if !strings.Contains(message, addr.String()) || !strings.Contains(message, "loopback addresses only") || !strings.Contains(message, "a datagram") {
			t.Errorf("%s is not a loopback address; the guard said %q, want a refusal that names it and the way out", text, message)
		}
	}
}

// loopbackInterface names this machine's loopback interface.
func loopbackInterface(t *testing.T) string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			return iface.Name
		}
	}
	t.Skip("this machine has no loopback interface")
	return ""
}

// noSuchInterface is the name of an interface no machine has.
const noSuchInterface = "raadmap-none0"

// TestAnAddressOfOneLinkIsLocalOnTheLoopbackInterface checks the second
// kind of address that stays on this machine: a link-local address, or the
// group of every node on a link, written with the loopback interface. The
// same address on another interface, on one that does not exist, or with no
// interface at all is refused, and so is an address of any wider scope,
// whatever interface is written beside it.
func TestAnAddressOfOneLinkIsLocalOnTheLoopbackInterface(t *testing.T) {
	lo := loopbackInterface(t)
	for _, text := range []string{"ff02::1%" + lo, "fe80::1%" + lo, "ff01::1%" + lo} {
		if message := stoppedBy(func() { MayReach("an echo request", netip.MustParseAddr(text)) }); message != "" {
			t.Errorf("%s stays on this machine and was refused: %s", text, message)
		}
	}
	for _, text := range []string{
		"ff02::1", "fe80::1", "ff02::1%" + noSuchInterface, "fe80::1%" + noSuchInterface,
		"2001:db8::5%" + lo, "fd00:db8::5%" + lo, "ff05::2%" + lo, "ff0e::1%" + lo,
	} {
		if message := stoppedBy(func() { MayReach("an echo request", netip.MustParseAddr(text)) }); message == "" {
			t.Errorf("%s may leave this machine and was let through", text)
		}
	}
}

// TestATestMayDeclareAnInterfaceThatLeadsNowhere checks the one allowance a
// test can make: it names an interface only this machine is on, and a
// link-scoped address on it passes until that test ends. An address of
// wider scope on the same interface is still refused.
func TestATestMayDeclareAnInterfaceThatLeadsNowhere(t *testing.T) {
	group := netip.MustParseAddr("ff02::1%" + noSuchInterface)
	t.Run("declared", func(t *testing.T) {
		LeadsNowhere(t, noSuchInterface)
		if message := stoppedBy(func() { MayReach("an echo request", group) }); message != "" {
			t.Errorf("%s is on a declared interface and was refused: %s", group, message)
		}
		if message := stoppedBy(func() { MayReach("an echo request", netip.MustParseAddr("2001:db8::5%"+noSuchInterface)) }); message == "" {
			t.Error("a public address was let through because a declared interface was written beside it")
		}
	})
	if message := stoppedBy(func() { MayReach("an echo request", group) }); message == "" {
		t.Errorf("%s was let through after the test that declared its interface had ended", group)
	}
}

// TestAnAddressHeldAsTextIsReadFirst checks the form of the guard for an
// address that reaches the engine as text: alone or with a port, a loopback
// address passes and another is stopped, and text that is no address is
// stopped too, since a test cannot show it to be local.
func TestAnAddressHeldAsTextIsReadFirst(t *testing.T) {
	for _, text := range []string{"127.0.0.1", "127.0.0.1:80", "[::1]:443", "::1"} {
		if message := stoppedBy(func() { MayReachText("a connection", text) }); message != "" {
			t.Errorf("%s is a loopback address and was refused: %s", text, message)
		}
	}
	for _, text := range []string{"192.0.2.7", "192.0.2.7:80", "[2001:db8::5]:443", "[fe80::1%en0]:22", "example.test:80", "", "localhost:80"} {
		if message := stoppedBy(func() { MayReachText("a connection", text) }); !strings.Contains(message, "a connection") {
			t.Errorf("%q was not stopped (the guard said %q)", text, message)
		}
	}
}

// TestATestMayResolveLocalhostOnly checks the rule for names: localhost
// passes however it is written, and every other name stops the program
// with a message that names it. A name that only begins or ends like
// localhost is another name.
func TestATestMayResolveLocalhostOnly(t *testing.T) {
	for _, name := range []string{"localhost", "LOCALHOST", "localhost.", "LocalHost."} {
		if message := stoppedBy(func() { MayResolve("the system's resolver", name) }); message != "" {
			t.Errorf("%s was refused: %s", name, message)
		}
	}
	for _, name := range []string{"example.test", "printer.local", "localhost.example.test", "notlocalhost", "a.localhost", "localhost..", ""} {
		message := stoppedBy(func() { MayResolve("the system's resolver", name) })
		if !strings.Contains(message, `"`+name+`"`) || !strings.Contains(message, "localhost only") || !strings.Contains(message, "the system's resolver") {
			t.Errorf("%q is not localhost; the guard said %q, want a refusal that names it and who was about to ask", name, message)
		}
	}
}

// TestAHostOfTheWebIsAnAddressOrAName checks the form of the guard for the
// host an address of the web names: a loopback address and localhost pass,
// and any other address or name is stopped with a message that says which
// way out was about to be taken.
func TestAHostOfTheWebIsAnAddressOrAName(t *testing.T) {
	for _, host := range append([]string{"localhost", "LOCALHOST"}, loopback...) {
		if message := stoppedBy(func() { MayReachHost("a download", host) }); message != "" {
			t.Errorf("%s stays on this machine and was refused: %s", host, message)
		}
	}
	for _, host := range append([]string{"example.test", "services.example.test", "localhost.example.test", ""}, notLoopback...) {
		if message := stoppedBy(func() { MayReachHost("a download", host) }); !strings.Contains(message, "a download") {
			t.Errorf("%q was not stopped (the guard said %q)", host, message)
		}
	}
}

// TestAProgramBuiltForUseIsNotStopped checks the other answer of the guard:
// outside a test every address and every name pass, so a real run reaches
// what it was told to reach.
func TestAProgramBuiltForUseIsNotStopped(t *testing.T) {
	const builtForUse = false
	for _, text := range notLoopback {
		if !Reachable(builtForUse, netip.MustParseAddr(text)) {
			t.Errorf("%s was refused in a program built for use", text)
		}
	}
	for _, name := range []string{"example.test", "printer.local", ""} {
		if !Resolvable(builtForUse, name) {
			t.Errorf("the name %q was refused in a program built for use", name)
		}
	}
}
