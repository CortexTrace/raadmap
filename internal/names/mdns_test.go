package names

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// mdnsResolver returns a resolver that asks only multicast DNS, on the
// stand-in's port.
func mdnsResolver(device *standIn) *Resolver {
	return &Resolver{Wait: testWait, Without: []string{"reverse-dns", "netbios", "upnp"}, ports: ports{mdns: device.port}}
}

func TestReverseNameIsWrittenBackwards(t *testing.T) {
	tests := map[string]string{
		"192.168.1.20": "20.1.168.192.in-addr.arpa",
		"127.0.0.1":    "1.0.0.127.in-addr.arpa",
		"fe80::1":      "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
		"fd00::ab:c":   "c.0.0.0.b.a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
	}
	for address, want := range tests {
		if got := reverseName(netip.MustParseAddr(address)); got != want {
			t.Errorf("reverseName(%s) = %q; want %q", address, got, want)
		}
	}
}

func TestMDNSReportsTheNameAndTheServices(t *testing.T) {
	device := respond(t, func(request []byte) [][]byte { return [][]byte{withID(mdnsAnswer, request)} })
	started := time.Now()
	names, details, err := mdnsResolver(device).Lookup(context.Background(), loopback)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0].Name != "printer-3f.local" || names[0].Source != "mdns" {
		t.Errorf("names %+v; want printer-3f.local from mdns", names)
	}
	if want := []string{"_http._tcp", "_ipp._tcp"}; !slices.Equal(details.Services, want) {
		t.Errorf("services %v; want %v", details.Services, want)
	}
	if elapsed := time.Since(started); elapsed > testWait/2 {
		t.Errorf("a full answer took %s; the lookup should return when it has its answer, not wait out its %s", elapsed, testWait)
	}
	requests := device.received()
	if len(requests) != 1 {
		t.Fatalf("the device was sent %d datagrams; want one", len(requests))
	}
	wantQuestion, _ := buildQuery(0, "1.0.0.127.in-addr.arpa", servicesName)
	if string(requests[0][2:]) != string(wantQuestion[2:]) {
		t.Errorf("the question sent was\n% x\nwant (after the identifier)\n% x", requests[0], wantQuestion)
	}
}

func TestMDNSGathersAnAnswerSentInTwoParts(t *testing.T) {
	// The name in one message and the services in another, as a device may
	// send them.
	nameOnly := join(
		[]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00},
		[]byte("\x011\x010\x010\x03127\x07in-addr\x04arpa\x00"),
		[]byte{0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x0d},
		[]byte("\x05Kiosk\x05local\x00"),
	)
	servicesOnly := join(
		[]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00},
		[]byte("\x09_services\x07_dns-sd\x04_udp\x05local\x00"),
		[]byte{0x00, 0x0c, 0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x15}, // the class carries its top bit
		[]byte("\x08_airplay\x04_tcp\x05local\x00"),
	)
	device := respond(t, func(request []byte) [][]byte {
		return [][]byte{withID(nameOnly, request), withID(servicesOnly, request)}
	})
	names, details, _ := mdnsResolver(device).Lookup(context.Background(), loopback)
	if len(names) != 1 || names[0].Name != "Kiosk.local" {
		t.Errorf("names %+v; want Kiosk.local", names)
	}
	if !slices.Equal(details.Services, []string{"_airplay._tcp"}) {
		t.Errorf("services %v; want _airplay._tcp", details.Services)
	}
}

func TestMDNSStopsListeningSoonAfterAPartialAnswer(t *testing.T) {
	nameOnly := join(
		[]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00},
		[]byte("\x011\x010\x010\x03127\x07in-addr\x04arpa\x00"),
		[]byte{0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x0d},
		[]byte("\x05Kiosk\x05local\x00"),
	)
	device := respond(t, func(request []byte) [][]byte { return [][]byte{withID(nameOnly, request)} })
	resolver := mdnsResolver(device)
	resolver.Wait = 5 * time.Second
	started := time.Now()
	names, _, _ := resolver.Lookup(context.Background(), loopback)
	if len(names) != 1 {
		t.Errorf("names %+v; want one", names)
	}
	if elapsed := time.Since(started); elapsed > resolver.Wait/2 {
		t.Errorf("the lookup listened for %s after a partial answer; want about %s", elapsed, mdnsSettle)
	}
}

func TestMDNSIgnoresAnAnswerToAnotherQuestion(t *testing.T) {
	device := respond(t, func(request []byte) [][]byte {
		wrong := withID(mdnsAnswer, request)
		wrong[0] ^= 0xff
		return [][]byte{wrong}
	})
	names, details, _ := mdnsResolver(device).Lookup(context.Background(), loopback)
	if len(names) != 0 || len(details.Services) != 0 {
		t.Errorf("an answer with another identifier was believed: %+v %+v", names, details)
	}
}

func TestMDNSIgnoresAnAnswerFromAnotherPort(t *testing.T) {
	// Every multicast DNS answer comes from the port asked. A datagram
	// from elsewhere is someone else's, however right it looks.
	device := respondFromAnotherPort(t, func(request []byte) [][]byte { return [][]byte{withID(mdnsAnswer, request)} })
	resolver := mdnsResolver(device)
	resolver.Wait = shortWait
	names, _, _ := resolver.Lookup(context.Background(), loopback)
	if len(names) != 0 {
		t.Errorf("an answer from another port was believed: %+v", names)
	}
}

// TestMDNSKeepsAHostileNameAsSent reads a name that holds an escape
// sequence, a line break, a bell and a NUL. The name keeps each character
// as the device sent it, the line break folded into a space, for the
// output formats to escape.
func TestMDNSKeepsAHostileNameAsSent(t *testing.T) {
	hostile := join(
		[]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00},
		[]byte("\x011\x010\x010\x03127\x07in-addr\x04arpa\x00"),
		[]byte{0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x17},
		[]byte("\x0fbad\x1b[2J\r\nname\x07\x00\x05local\x00"),
	)
	device := respond(t, func(request []byte) [][]byte { return [][]byte{withID(hostile, request)} })
	names, _, _ := mdnsResolver(device).Lookup(context.Background(), loopback)
	if len(names) != 1 || names[0].Name != "bad\x1b[2J name\x07\x00.local" {
		t.Errorf("names %q; want the characters as the device sent them", names)
	}
}

func TestAddServiceAcceptsOnlyTheShapeOfAServiceType(t *testing.T) {
	accepted := map[string]string{
		"_ipp._tcp.local":           "_ipp._tcp",
		"_sleep-proxy._UDP.LOCAL":   "_sleep-proxy._udp",
		"_apple-mobdev2._tcp.local": "_apple-mobdev2._tcp",
		"_googlecast._tcp.local":    "_googlecast._tcp",
	}
	for name, want := range accepted {
		if got := addService(nil, strings.Split(name, ".")); len(got) != 1 || got[0] != want {
			t.Errorf("addService(%q) = %v; want %q", name, got, want)
		}
	}
	refused := [][]string{
		{"_ipp", "_tcp"},                  // no domain
		{"_ipp", "_tcp", "example"},       // another domain
		{"_ipp", "_sctp", "local"},        // another transport
		{"ipp", "_tcp", "local"},          // no mark
		{"_", "_tcp", "local"},            // no service name
		{"_i\x1b[31mpp", "_tcp", "local"}, // an escape sequence
		{"_ipp pp", "_tcp", "local"},      // a space
		{"_" + strings.Repeat("x", 40), "_tcp", "local"},
		{"instance", "_ipp", "_tcp", "local"}, // an instance, not a type
	}
	for _, labels := range refused {
		if got := addService(nil, labels); len(got) != 0 {
			t.Errorf("addService(%q) = %v; want it refused", labels, got)
		}
	}
	var services []string
	for i := range 2 * maxServices {
		services = addService(services, []string{"_svc" + strings.Repeat("a", i%20) + string(rune('a'+i%26)), "_tcp", "local"})
	}
	if len(services) > maxServices {
		t.Errorf("%d services kept; the bound is %d", len(services), maxServices)
	}
	if again := addService([]string{"_ipp._tcp"}, []string{"_ipp", "_tcp", "local"}); len(again) != 1 {
		t.Errorf("a service was listed twice: %v", again)
	}
}
