package names

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
)

// nodeStatusAnswer is a NetBIOS node status answer written out by hand
// (RFC 1002 section 4.2.18): a computer called FRONTDESK in the workgroup
// OFFICE. The first two bytes are the identifier, which a test sets to
// match its request.
var nodeStatusAnswer = join(
	[]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, // an answer with one record
	[]byte("\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"),                             // the name asked: "*"
	[]byte{0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53},             // node status, Internet, 83 bytes
	[]byte{0x04},                                   // four names
	[]byte("FRONTDESK      \x00\x04\x00"),          // the computer's own name, active
	[]byte("OFFICE         \x00\x84\x00"),          // the workgroup: a group name
	[]byte("FRONTDESK      \x20\x04\x00"),          // the name it shares files under
	[]byte("\x01\x02__MSBROWSE__\x02\x01\x84\x00"), // the browser's marker, a group name
	[]byte{0x3c, 0x22, 0xfb, 0x01, 0x02, 0x03},     // statistics: the unit's hardware address
	[]byte{0x00, 0x00, 0x00, 0x00},                 // and the start of its counters
)

func TestNodeStatusRequestIsWrittenByTheBook(t *testing.T) {
	want := join(
		[]byte{0xab, 0xcd, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // a query with one question
		[]byte("\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"),                             // "*" and fifteen zero bytes, encoded
		[]byte{0x00, 0x21, 0x00, 0x01},                                                 // node status, Internet
	)
	if got := nodeStatusRequest(0xabcd); !bytes.Equal(got, want) {
		t.Errorf("request:\n% x\nwant:\n% x", got, want)
	}
}

func TestNetBIOSReportsTheComputerAndItsWorkgroup(t *testing.T) {
	device := respond(t, func(request []byte) [][]byte { return [][]byte{withID(nodeStatusAnswer, request)} })
	resolver := &Resolver{Wait: testWait, Without: []string{"reverse-dns", "mdns", "upnp"}, ports: ports{netbios: device.port}}
	names, details, err := resolver.Lookup(context.Background(), loopback)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0].Name != "FRONTDESK" || names[0].Source != "netbios" {
		t.Errorf("names %+v; want FRONTDESK from netbios", names)
	}
	if details.Workgroup != "OFFICE" {
		t.Errorf("workgroup %q; want OFFICE", details.Workgroup)
	}
	requests := device.received()
	if len(requests) != 1 || !bytes.Equal(requests[0][2:], nodeStatusRequest(0)[2:]) {
		t.Errorf("the device was sent %d datagrams: % x", len(requests), requests)
	}
}

func TestNetBIOSIsNotAskedOverIPv6(t *testing.T) {
	network := &recorder{}
	resolver := &Resolver{Wait: testWait, Without: []string{"reverse-dns", "mdns", "upnp"}, send: network.send}
	if _, _, err := resolver.Lookup(context.Background(), netip.MustParseAddr("fe80::1")); err != nil {
		t.Fatal(err)
	}
	if network.count() != 0 {
		t.Errorf("%d NetBIOS questions were sent to an IPv6 address", network.count())
	}
}

func TestPickNamesChoosesByWhatEachNameIsFor(t *testing.T) {
	const active, group = 0x0400, 0x8000
	tests := []struct {
		name          string
		table         []nodeName
		wantComputer  string
		wantWorkgroup string
	}{
		{"own name and workgroup", []nodeName{{"PC1", 0x00, active}, {"HOME", 0x00, active | group}}, "PC1", "HOME"},
		{"only the file server name", []nodeName{{"NAS", 0x20, active}}, "NAS", ""},
		{"own name wins over the file server name", []nodeName{{"SHARE", 0x20, active}, {"PC1", 0x00, active}}, "PC1", ""},
		{"a name in conflict is not reported", []nodeName{{"PC1", 0x00, active | flagConflict}, {"PC2", 0x20, active}}, "PC2", ""},
		{"a name being given up is not reported", []nodeName{{"OLD", 0x00, active | flagDeregistering}}, "", ""},
		{"other purposes are not names", []nodeName{{"HOME", 0x1e, active | group}, {"HOME", 0x1d, active}}, "", ""},
		{"an empty name is skipped", []nodeName{{"", 0x00, active}, {"PC1", 0x00, active}}, "PC1", ""},
		{"nothing", nil, "", ""},
	}
	for _, test := range tests {
		computer, workgroup := pickNames(test.table)
		if computer != test.wantComputer || workgroup != test.wantWorkgroup {
			t.Errorf("%s: %q, %q; want %q, %q", test.name, computer, workgroup, test.wantComputer, test.wantWorkgroup)
		}
	}
}

func TestParseNodeStatusKeepsOnlyPrintableText(t *testing.T) {
	hostile := join(
		[]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00},
		[]byte("\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"),
		[]byte{0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13},
		[]byte{0x01},
		[]byte("EV\x1b[31mIL\x07\xff\xfe   \x00\x04\x00"),
	)
	table, ok := parseNodeStatus(hostile, 0)
	if !ok || len(table) != 1 || table[0].name != "EV[31mIL" {
		t.Errorf("table %+v, ok %v; want the name without its control characters", table, ok)
	}
}

func TestParseNodeStatusRefusesADamagedAnswer(t *testing.T) {
	if _, ok := parseNodeStatus(mdnsAnswer, 0); ok {
		t.Error("a multicast DNS answer was read as a name table")
	}
	tooMany := append([]byte(nil), nodeStatusAnswer...)
	tooMany[56] = 0xff // claims 255 names; the data holds four
	if _, ok := parseNodeStatus(tooMany, 0); ok {
		t.Error("a table that claims more names than it holds was accepted")
	}
	for length := range len(nodeStatusAnswer) {
		parseNodeStatus(nodeStatusAnswer[:length], 0) // must not panic
	}
	if _, ok := parseNodeStatus(nodeStatusAnswer[:len(nodeStatusAnswer)-1], 0); ok {
		t.Error("a cut-off answer was accepted")
	}
}
