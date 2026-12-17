package dnsclient

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/cortextrace/raadmap/internal/dnsclient/dnstest"
)

// testTimeout bounds one question in a test; a loopback server answers at
// once, so it is reached only where a test wants a server to stay silent.
const testTimeout = 500 * time.Millisecond

// labZone is the zone the tests ask about.
func labZone() dnstest.Zone {
	return dnstest.Zone{
		Addresses: map[string][]netip.Addr{
			"web.lab.test.":  {netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("::1")},
			"four.lab.test.": {netip.MustParseAddr("127.0.0.4")},
		},
		Aliases: map[string]string{
			"www.lab.test.":   "alias.lab.test.",
			"alias.lab.test.": "web.lab.test.",
		},
		Pointers: map[string][]string{
			"2.0.0.127.in-addr.arpa.": {"web.lab.test."},
			"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.": {"six.lab.test."},
		},
	}
}

// serve starts a loopback server for a zone and returns it with a client
// that asks it.
func serve(t *testing.T, zone dnstest.Zone) (*dnstest.Server, *Client) {
	t.Helper()
	server, err := dnstest.Start(zone)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server, &Client{Servers: []netip.AddrPort{server.Addr()}, Timeout: testTimeout}
}

func TestLookupNetIPAsksTheNamedServer(t *testing.T) {
	server, client := serve(t, labZone())
	cases := []struct {
		network string
		want    []string
	}{
		{"ip", []string{"127.0.0.2", "::1"}},
		{"ip4", []string{"127.0.0.2"}},
		{"ip6", []string{"::1"}},
	}
	for _, c := range cases {
		addrs, err := client.LookupNetIP(context.Background(), c.network, "web.lab.test")
		if err != nil {
			t.Fatalf("%s: %v", c.network, err)
		}
		var got []string
		for _, a := range addrs {
			got = append(got, a.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.network, got, c.want)
		}
	}
	if asked := server.Asked(); !slices.Contains(asked, "web.lab.test. TypeA") || !slices.Contains(asked, "web.lab.test. TypeAAAA") {
		t.Errorf("the server was asked %v, not for both kinds of address", asked)
	}
}

func TestLookupNetIPFollowsAliases(t *testing.T) {
	_, client := serve(t, labZone())
	addrs, err := client.LookupNetIP(context.Background(), "ip4", "www.lab.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].String() != "127.0.0.2" {
		t.Errorf("got %v, want the address at the end of the chain of aliases", addrs)
	}
}

func TestANameTheServerDoesNotKnowIsAnError(t *testing.T) {
	_, client := serve(t, labZone())
	_, err := client.LookupNetIP(context.Background(), "ip", "nowhere.lab.test")
	if !errors.Is(err, ErrNoSuchName) {
		t.Fatalf("got %v, want ErrNoSuchName", err)
	}
	// A name with an address of one family only is found in that family
	// and is an error in the other.
	if _, err := client.LookupNetIP(context.Background(), "ip6", "four.lab.test"); !errors.Is(err, ErrNoSuchName) {
		t.Errorf("an IPv6 lookup of an IPv4-only name: got %v, want ErrNoSuchName", err)
	}
	if addrs, err := client.LookupNetIP(context.Background(), "ip", "four.lab.test"); err != nil || len(addrs) != 1 {
		t.Errorf("a lookup of both families of an IPv4-only name: got %v, %v", addrs, err)
	}
}

func TestLookupAddrAsksForThePointer(t *testing.T) {
	server, client := serve(t, labZone())
	names, err := client.LookupAddr(context.Background(), "127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{"web.lab.test."}) {
		t.Errorf("got %v", names)
	}
	names, err = client.LookupAddr(context.Background(), "::1")
	if err != nil || !slices.Equal(names, []string{"six.lab.test."}) {
		t.Errorf("IPv6: got %v, %v", names, err)
	}
	if !slices.Contains(server.Asked(), "2.0.0.127.in-addr.arpa. TypePTR") {
		t.Errorf("the server was asked %v", server.Asked())
	}
	if _, err := client.LookupAddr(context.Background(), "127.0.0.9"); !errors.Is(err, ErrNoSuchName) {
		t.Errorf("an address with no pointer: got %v, want ErrNoSuchName", err)
	}
}

func TestATruncatedAnswerIsAskedAgainOverTCP(t *testing.T) {
	zone := labZone()
	zone.TruncateDatagrams = true
	server, client := serve(t, zone)
	addrs, err := client.LookupNetIP(context.Background(), "ip4", "web.lab.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].String() != "127.0.0.2" {
		t.Errorf("got %v", addrs)
	}
	if server.OverStream() != 1 {
		t.Errorf("%d question(s) came over TCP, want 1", server.OverStream())
	}
}

func TestTheNextServerIsAskedWhenOneFails(t *testing.T) {
	failing, _ := serve(t, dnstest.Zone{Fail: true})
	working, _ := serve(t, labZone())
	client := &Client{Servers: []netip.AddrPort{failing.Addr(), working.Addr()}, Timeout: testTimeout}
	addrs, err := client.LookupNetIP(context.Background(), "ip4", "web.lab.test")
	if err != nil || len(addrs) != 1 {
		t.Fatalf("got %v, %v", addrs, err)
	}
	if len(failing.Asked()) == 0 {
		t.Error("the first server was never asked")
	}
	// "No such name" is an answer: the second server is not asked.
	before := len(working.Asked())
	client = &Client{Servers: []netip.AddrPort{working.Addr(), failing.Addr()}, Timeout: testTimeout}
	asked := len(failing.Asked())
	if _, err := client.LookupNetIP(context.Background(), "ip4", "nowhere.lab.test"); !errors.Is(err, ErrNoSuchName) {
		t.Fatalf("got %v", err)
	}
	if len(failing.Asked()) != asked || len(working.Asked()) != before+1 {
		t.Error("a server was asked after another had answered that the name does not exist")
	}
}

func TestAServerThatFailsIsNamedInTheError(t *testing.T) {
	server, client := serve(t, dnstest.Zone{Fail: true})
	_, err := client.LookupNetIP(context.Background(), "ip4", "web.lab.test")
	if err == nil || !strings.Contains(err.Error(), server.Addr().Addr().String()) {
		t.Errorf("got %v, want an error that names the server", err)
	}
	if _, err := new(Client).LookupNetIP(context.Background(), "ip4", "web.lab.test"); err == nil {
		t.Error("a client with no server answered")
	}
}

func TestReverseName(t *testing.T) {
	cases := map[string]string{
		"192.0.2.7":   "7.2.0.192.in-addr.arpa.",
		"2001:db8::1": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
	}
	for addr, want := range cases {
		if got := ReverseName(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: got %s, want %s", addr, got, want)
		}
	}
}

func TestAReplyThatDoesNotAnswerTheQuestionIsRefused(t *testing.T) {
	question, err := newQuestion("web.lab.test.")
	if err != nil {
		t.Fatal(err)
	}
	query, err := buildQuery(7, question)
	if err != nil {
		t.Fatal(err)
	}
	// The query itself is no response, and a response to another
	// identifier is not the answer.
	if _, _, err := readAnswer(query, 7, question); err == nil {
		t.Error("a message that is not a response was taken for the answer")
	}
	if _, _, err := readAnswer([]byte("not a DNS message"), 7, question); err == nil {
		t.Error("bytes that are no message were taken for the answer")
	}
}

// newQuestion builds the question for the IPv4 addresses of a name written
// in full.
func newQuestion(name string) (dnsmessage.Question, error) {
	parsed, err := dnsmessage.NewName(name)
	return dnsmessage.Question{Name: parsed, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, err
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

// TestTheWayOutIsGuarded checks that a question to a server that is not on
// this machine is stopped before a socket is opened, so that no test can
// ask a real DNS server.
func TestTheWayOutIsGuarded(t *testing.T) {
	for _, text := range []string{"192.0.2.53", "203.0.113.9", "2001:db8::53", "192.168.1.1"} {
		client := New([]netip.Addr{netip.MustParseAddr(text)})
		message := stoppedBy(func() { _, _ = client.LookupNetIP(context.Background(), "ip", "example.test") })
		if !strings.Contains(message, "realnet") {
			t.Errorf("a forward lookup through %s was not stopped by the guard (%q)", text, message)
		}
		message = stoppedBy(func() { _, _ = client.LookupAddr(context.Background(), "192.0.2.1") })
		if !strings.Contains(message, "realnet") {
			t.Errorf("a reverse lookup through %s was not stopped by the guard (%q)", text, message)
		}
	}
}
