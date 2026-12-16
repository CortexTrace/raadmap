package discover

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// TestAScriptedEngineSendsNothingAndKeepsTheRules checks the Engine other
// packages test with: it follows the script, records what it would have
// sent, and is otherwise the real Engine, rules and all.
func TestAScriptedEngineSendsNothingAndKeepsTheRules(t *testing.T) {
	script := Script{
		Table:    []Entry{resolved("fe80::7%en0", "00:00:5e:00:53:07")},
		AllNodes: addrs("fe80::1%en0", "fd12:3456::1"),
		NoEcho:   []Family{IPv4},
	}
	e, wire := NewScripted(Config{Networks: testNetworks()}, script)
	defer e.Close()
	if e.EchoError(IPv4) == nil || e.EchoError(IPv6) != nil {
		t.Errorf("echo: %v for IPv4, %v for IPv6; the script refuses IPv4 alone", e.EchoError(IPv4), e.EchoError(IPv6))
	}
	got := e.Multicast(context.Background(), time.Second, nil)
	if want := addrs("fe80::1%en0", "fe80::7%en0"); !slices.Equal(got.Found, want) || got.Elsewhere != 1 {
		t.Errorf("found %v with %d elsewhere, want %v and the one made-up address left out", got.Found, got.Elsewhere, want)
	}
	if want := addrs("ff02::1%en0"); !slices.Equal(wire.Groups(), want) {
		t.Errorf("groups asked = %v, want %v", wire.Groups(), want)
	}

	// A sweep sends an echo request where the script allows one and a
	// datagram where it does not; this script lists no device that
	// answers either.
	findings := e.Sweep(context.Background(), Request{
		Targets: targets("192.168.1.7", "fd00:db8::9"), Echo: true, Datagram: true, Wait: time.Millisecond,
	})
	if len(findings) != 2 || findings[0].Up || findings[1].Up {
		t.Errorf("findings = %+v", findings)
	}
	sent := wire.Sent()
	slices.SortFunc(sent, func(a, b netip.Addr) int { return a.Compare(b) })
	if want := addrs("192.168.1.7", "fd00:db8::9"); !slices.Equal(sent, want) {
		t.Errorf("sent to %v, want one request to each of %v", sent, want)
	}

	broken := errors.New("no table in this test")
	unreadable, _ := NewScripted(Config{Networks: testNetworks()}, Script{TableError: broken})
	defer unreadable.Close()
	if err := unreadable.TableError(context.Background()); !errors.Is(err, broken) {
		t.Errorf("table error = %v", err)
	}

	// A build with no reader for the neighbour table: the Engine says so,
	// and every reading fails as the system's reader does there.
	if !e.TableSupported() || !unreadable.TableSupported() {
		t.Error("a scripted Engine reads a table unless its script says the build has no reader")
	}
	without, _ := NewScripted(Config{Networks: testNetworks()}, Script{NoTableReader: true, Table: []Entry{resolved("192.168.1.9", "00:00:5e:00:53:09")}})
	defer without.Close()
	if without.TableSupported() {
		t.Error("an Engine scripted with no table reader says it can read the table")
	}
	if err := without.TableError(context.Background()); !errors.Is(err, errNoTableReader) {
		t.Errorf("table error on a build with no reader = %v, want %v", err, errNoTableReader)
	}

	// A table that fails now and then: only the readings listed.
	flaky, wire := NewScripted(Config{Networks: testNetworks()}, Script{TableError: broken, FailedReadings: []int{2}})
	defer flaky.Close()
	for reading, fails := range []bool{false, true, false} {
		if err := flaky.TableError(context.Background()); (err != nil) != fails {
			t.Errorf("reading %d: error = %v, want a failure only on the second reading", reading+1, err)
		}
	}
	if wire.Readings() != 3 {
		t.Errorf("the wire counted %d reading(s), want 3", wire.Readings())
	}
}

// TestAScriptedNetworkAnswersWhatItsScriptLists checks the answers a script
// can give: a device listed for echo requests answers one, a device listed
// for datagrams answers the datagram a machine that refuses echo requests
// sends in its place, and an address the script lists for neither is not
// found.
func TestAScriptedNetworkAnswersWhatItsScriptLists(t *testing.T) {
	echoing, _ := NewScripted(Config{Networks: testNetworks()}, Script{Echo: addrs("192.168.1.7")})
	defer echoing.Close()
	findings := echoing.Sweep(context.Background(), Request{
		Targets: targets("192.168.1.7", "192.168.1.8"), Echo: true, Datagram: true, Wait: time.Millisecond,
	})
	if len(findings) != 2 || !findings[0].Up || findings[1].Up {
		t.Fatalf("findings = %+v, want the first address up and the second not", findings)
	}
	if n := findings[0].Neighbour; n == nil || !slices.Equal(n.Methods, []string{output.MethodEcho}) || findings[0].Latency != scriptedLatency {
		t.Errorf("the device that answers an echo request: %+v after %v, want it found by echo after %v", n, findings[0].Latency, scriptedLatency)
	}

	knocked, _ := NewScripted(Config{Networks: testNetworks()}, Script{NoEcho: []Family{IPv4}, Datagram: addrs("192.168.1.8")})
	defer knocked.Close()
	findings = knocked.Sweep(context.Background(), Request{
		Targets: targets("192.168.1.7", "192.168.1.8"), Echo: true, Datagram: true, Wait: time.Millisecond,
	})
	if len(findings) != 2 || findings[0].Up || !findings[1].Up {
		t.Fatalf("findings = %+v, want the second address up and the first not", findings)
	}
	if n := findings[1].Neighbour; n == nil || !slices.Equal(n.Methods, []string{output.MethodDatagram}) {
		t.Errorf("the device that answers a datagram: %+v, want it found by datagram", n)
	}
}
