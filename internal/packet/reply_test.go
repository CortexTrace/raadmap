package packet

import (
	"net/netip"
	"testing"
	"time"
)

// The addresses of the replies below: a scanner and a target on a network
// reserved for documentation (RFC 5737, RFC 3849), and a router between.
var (
	scanner4 = netip.MustParseAddr("192.0.2.10")
	target4  = netip.MustParseAddr("192.0.2.20")
	router4  = netip.MustParseAddr("192.0.2.1")
	scanner6 = netip.MustParseAddr("2001:db8::10")
	target6  = netip.MustParseAddr("2001:db8::20")
)

// The probe every reply below answers: a SYN from port 40000 to port 80.
var probe = TCPHeader{SrcPort: 40000, DstPort: 80, Seq: 7000, Flags: FlagSYN, Window: 65535, MSS: 1460}

// answerTo builds the segment a port sends back to the probe.
func answerTo(flags TCPFlags, src, dst netip.Addr) []byte {
	return TCPHeader{SrcPort: probe.DstPort, DstPort: probe.SrcPort, Seq: 99, Ack: probe.Seq + 1, Flags: flags, Window: 1}.Marshal(src, dst)
}

// in4 and in6 put a segment or message in an IP packet.
func in4(proto uint8, src, dst netip.Addr, data []byte) []byte {
	return append(IPv4Header{Protocol: proto, Src: src, Dst: dst}.Marshal(len(data)), data...)
}

func in6(proto uint8, src, dst netip.Addr, data []byte) []byte {
	return append(IPv6Header{NextHeader: proto, Src: src, Dst: dst}.Marshal(len(data)), data...)
}

// unreachableAbout builds the ICMP error a router sends about a packet it
// could not deliver: eight bytes of its own, then the start of the packet.
// RFC 792 promises the IP header and 64 bits of what it carried; quoted
// says how much more of the packet than that the error holds.
func unreachableAbout(kind, code uint8, packet []byte, headerLen, quoted int) []byte {
	message := []byte{kind, code, 0, 0, 0, 0, 0, 0}
	return append(message, packet[:headerLen+quoted]...)
}

func TestASegmentIsReadAsAReplyOnItsFlow(t *testing.T) {
	at := time.Unix(1, 0)
	want := NewFlow(ProtoTCP, target4, 80, 40000)
	reply, err := DecodeTCP(target4, answerTo(FlagSYN|FlagACK, target4, scanner4), at)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Flow != want || reply.Kind != KindTCP || reply.From != target4 || reply.TCP.Ack != 7001 || !reply.At.Equal(at) {
		t.Errorf("DecodeTCP = %+v", reply)
	}
	// The same segment inside its IP packet, as a capture delivers it.
	whole, err := DecodeIP(in4(ProtoTCP, target4, scanner4, answerTo(FlagSYN|FlagACK, target4, scanner4)), at)
	if err != nil {
		t.Fatal(err)
	}
	if whole.Flow != reply.Flow || whole.TCP != reply.TCP {
		t.Errorf("DecodeIP = %+v, want what DecodeTCP read", whole)
	}
	six, err := DecodeIP(in6(ProtoTCP, target6, scanner6, answerTo(FlagRST|FlagACK, target6, scanner6)), at)
	if err != nil {
		t.Fatal(err)
	}
	if six.Flow != NewFlow(ProtoTCP, target6, 80, 40000) || !six.TCP.Flags.Has(FlagRST) {
		t.Errorf("DecodeIP of an IPv6 packet = %+v", six)
	}
}

// TestOneAddressIsOneFlowHoweverItIsWritten checks that an address with the
// name of an interface, and an IPv4 address written as IPv6, name the flow
// their plain form names: a reply is read without either.
func TestOneAddressIsOneFlowHoweverItIsWritten(t *testing.T) {
	linkLocal := netip.MustParseAddr("fe80::1")
	if NewFlow(ProtoTCP, linkLocal.WithZone("en0"), 80, 1) != NewFlow(ProtoTCP, linkLocal, 80, 1) {
		t.Error("the name of an interface made another flow")
	}
	if NewFlow(ProtoTCP, netip.AddrFrom16(target4.As16()), 80, 1) != NewFlow(ProtoTCP, target4, 80, 1) {
		t.Error("an IPv4 address written as IPv6 made another flow")
	}
}

func TestAnUnreachableReportNamesTheFlowOfTheProbeItQuotes(t *testing.T) {
	at := time.Unix(2, 0)
	sent := in4(ProtoTCP, scanner4, target4, probe.Marshal(scanner4, target4))
	// Code 13 is "communication administratively prohibited" (RFC 1812
	// section 5.2.7.1), what a filtering router answers.
	message := unreachableAbout(ICMPv4Unreachable, 13, sent, IPv4HeaderLen, 8)
	reply, err := DecodeICMPv4(router4, message, at)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Flow != NewFlow(ProtoTCP, target4, 80, 40000) || reply.Kind != KindUnreachable ||
		reply.From != router4 || reply.TCP.Seq != probe.Seq || reply.ICMPCode != 13 {
		t.Errorf("DecodeICMPv4 = %+v", reply)
	}
	whole, err := DecodeIP(in4(ProtoICMP, router4, scanner4, message), at)
	if err != nil || whole.Flow != reply.Flow || whole.Kind != KindUnreachable {
		t.Errorf("DecodeIP of the same error = %+v, %v", whole, err)
	}

	sent6 := in6(ProtoTCP, scanner6, target6, probe.Marshal(scanner6, target6))
	// Code 1 is "communication with destination administratively
	// prohibited" (RFC 4443 section 3.1).
	message6 := unreachableAbout(ICMPv6Unreachable, 1, sent6, IPv6HeaderLen, len(sent6)-IPv6HeaderLen)
	six, err := DecodeIP(in6(ProtoICMPv6, target6, scanner6, message6), at)
	if err != nil {
		t.Fatal(err)
	}
	if six.Flow != NewFlow(ProtoTCP, target6, 80, 40000) || six.Kind != KindUnreachable || six.TCP.Seq != probe.Seq {
		t.Errorf("DecodeIP of an ICMPv6 error = %+v", six)
	}
}

func TestWhatIsNoReplyIsTurnedDown(t *testing.T) {
	at := time.Unix(3, 0)
	sent := in4(ProtoTCP, scanner4, target4, probe.Marshal(scanner4, target4))
	echoRequest := []byte{ICMPv4Echo, 0, 0, 0, 0, 1, 0, 1}
	reassembly := unreachableAbout(ICMPv4TimeExceeded, 1, sent, IPv4HeaderLen, 8)
	laterFragment := in4(ProtoTCP, target4, scanner4, answerTo(FlagSYN|FlagACK, target4, scanner4))
	laterFragment[ipv4OffFragment+1] = 0x10
	cases := map[string][]byte{
		"an echo request":                   in4(ProtoICMP, target4, scanner4, echoRequest),
		"a reassembly time exceeded":        in4(ProtoICMP, router4, scanner4, reassembly),
		"a datagram cut short":              in4(ProtoUDP, target4, scanner4, make([]byte, 4)),
		"an SCTP packet cut short":          in4(ProtoSCTP, target4, scanner4, make([]byte, 14)),
		"a packet of a protocol not read":   in4(47, target4, scanner4, make([]byte, 8)),
		"an error that quotes too little":   in4(ProtoICMP, router4, scanner4, unreachableAbout(ICMPv4Unreachable, 1, sent, IPv4HeaderLen, 4)),
		"an ICMP message cut short":         in4(ProtoICMP, router4, scanner4, []byte{3, 1, 0}),
		"a later fragment":                  laterFragment,
		"a segment cut short":               in4(ProtoTCP, target4, scanner4, make([]byte, 10)),
		"nothing at all":                    nil,
		"an ICMPv6 message of another type": in6(ProtoICMPv6, target6, scanner6, []byte{ICMPv6Echo, 0, 0, 0, 0, 0, 0, 0}),
	}
	for name, packet := range cases {
		if reply, err := DecodeIP(packet, at); err == nil {
			t.Errorf("%s was read as a reply: %+v", name, reply)
		}
	}
}

func TestARepliesDescription(t *testing.T) {
	reply, err := DecodeTCP(target4, answerTo(FlagSYN|FlagACK, target4, scanner4), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := reply.Describe(scanner4), "TCP 192.0.2.20:80 > 192.0.2.10:40000 SYN-ACK seq=99 ack=7001 win=1"; got != want {
		t.Errorf("Describe = %q\nwant       %q", got, want)
	}
	sent := in4(ProtoTCP, scanner4, target4, probe.Marshal(scanner4, target4))
	refused, err := DecodeICMPv4(router4, unreachableAbout(ICMPv4Unreachable, 13, sent, IPv4HeaderLen, 8), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	want := "ICMP 192.0.2.1 > 192.0.2.10 destination unreachable (type 3, code 13) about TCP 192.0.2.10:40000 > 192.0.2.20:80"
	if got := refused.Describe(scanner4); got != want {
		t.Errorf("Describe = %q\nwant       %q", got, want)
	}
}
