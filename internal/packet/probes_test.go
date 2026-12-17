package packet

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
	"time"
)

// TestTheSCTPChecksumIsCRC32c checks the table against the check value of
// CRC32c, e3069283 for the nine bytes "123456789", and that a packet
// sealed with it is found good and a changed one is not.
func TestTheSCTPChecksumIsCRC32c(t *testing.T) {
	if got := crc32.Checksum([]byte("123456789"), castagnoli); got != 0xe3069283 {
		t.Fatalf("CRC32c of the check string = %08x, want e3069283", got)
	}
	init := SCTPInit(40000, 80, 0x01020304)
	if !SCTPChecksumGood(init) {
		t.Errorf("a sealed INIT does not carry its own checksum: % x", init)
	}
	// The checksum is written least significant byte first (RFC 9260
	// appendix A), so reading it the other way must not match.
	stated := binary.LittleEndian.Uint32(init[sctpOffChecksum:])
	copied := append([]byte(nil), init...)
	binary.LittleEndian.PutUint32(copied[sctpOffChecksum:], 0)
	if crc32.Checksum(copied, castagnoli) != stated {
		t.Errorf("the checksum field is not the CRC32c of the packet")
	}
	init[len(init)-1] ^= 1
	if SCTPChecksumGood(init) {
		t.Errorf("a changed INIT still passes its checksum")
	}
}

// TestAnSCTPInitIsLaidOutByRFC9260 reads an INIT back field by field: the
// common header with a verification tag of zero, then one INIT chunk of
// twenty bytes with the initiate tag, a window, one stream each way and
// the initial TSN (RFC 9260 sections 3.1 and 3.3.2).
func TestAnSCTPInitIsLaidOutByRFC9260(t *testing.T) {
	init := SCTPInit(40000, 80, 0x0a0b0c0d)
	want := unhex(t, "9c 40 00 50 00 00 00 00")
	if !bytes.Equal(init[:8], want) {
		t.Errorf("common header = % x, want % x", init[:8], want)
	}
	chunk := unhex(t, "01 00 00 14 0a 0b 0c 0d 00 01 00 00 00 01 00 01 0a 0b 0c 0d")
	if !bytes.Equal(init[SCTPHeaderLen:], chunk) {
		t.Errorf("INIT chunk = % x\nwant        % x", init[SCTPHeaderLen:], chunk)
	}
	h, err := ParseSCTP(init)
	if err != nil || h.SrcPort != 40000 || h.DstPort != 80 || h.Tag != 0 || h.Chunk != SCTPChunkInit {
		t.Errorf("ParseSCTP = %+v, %v", h, err)
	}
	if h.String() != "INIT vtag=0" {
		t.Errorf("String = %q", h.String())
	}
}

// sctpAnswer builds the packet a port sends back to an INIT from port 40000
// to port 80: an INIT-ACK or an ABORT, with the given tag and flags.
func sctpAnswer(chunk, flags uint8, tag uint32) []byte {
	b := make([]byte, SCTPHeaderLen+sctpChunkHeaderLen)
	binary.BigEndian.PutUint16(b[sctpOffSrcPort:], 80)
	binary.BigEndian.PutUint16(b[sctpOffDstPort:], 40000)
	binary.BigEndian.PutUint32(b[sctpOffTag:], tag)
	b[SCTPHeaderLen], b[SCTPHeaderLen+1] = chunk, flags
	binary.BigEndian.PutUint16(b[SCTPHeaderLen+2:], sctpChunkHeaderLen)
	SealSCTP(b)
	return b
}

func TestAnSCTPAnswerIsReadOnItsFlow(t *testing.T) {
	at := time.Unix(4, 0)
	for _, chunk := range []uint8{SCTPChunkInitAck, SCTPChunkAbort} {
		reply, err := DecodeIP(in4(ProtoSCTP, target4, scanner4, sctpAnswer(chunk, 0, 77)), at)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Kind != KindSCTP || reply.Flow != NewFlow(ProtoSCTP, target4, 80, 40000) || reply.SCTP.Chunk != chunk || reply.SCTP.Tag != 77 {
			t.Errorf("chunk %d read as %+v", chunk, reply)
		}
	}
	abort, err := DecodeSCTP(target4, sctpAnswer(SCTPChunkAbort, SCTPFlagT, 0), at)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := abort.Describe(scanner4), "SCTP 192.0.2.20:80 > 192.0.2.10:40000 ABORT vtag=0 T"; got != want {
		t.Errorf("Describe = %q, want %q", got, want)
	}
}

// TestAUDPDatagramIsBuiltWithItsChecksum checks the layout of RFC 768 and
// that the checksum, over the pseudo-header, sums the datagram to zero.
func TestAUDPDatagramIsBuiltWithItsChecksum(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.10", "192.0.2.20"}, {"2001:db8::10", "2001:db8::20"}} {
		src, dst := scanner4, target4
		if pair[0] != "192.0.2.10" {
			src, dst = scanner6, target6
		}
		d := UDPHeader{SrcPort: 40000, DstPort: 53}.Marshal(src, dst, []byte("abc"))
		if len(d) != UDPHeaderLen+3 || binary.BigEndian.Uint16(d[udpOffLength:]) != 11 {
			t.Errorf("%s: datagram = % x", pair[0], d)
		}
		if TransportChecksum(src, dst, ProtoUDP, d) != 0 {
			t.Errorf("%s: the checksum does not sum the datagram to zero", pair[0])
		}
		h, data, err := ParseUDP(d)
		if err != nil || h.SrcPort != 40000 || h.DstPort != 53 || string(data) != "abc" {
			t.Errorf("%s: ParseUDP = %+v %q %v", pair[0], h, data, err)
		}
		reply, err := DecodeUDP(target4, UDPHeader{SrcPort: 53, DstPort: 40000}.Marshal(target4, scanner4, nil), time.Time{})
		if err != nil || reply.Kind != KindUDP || reply.Flow != NewFlow(ProtoUDP, target4, 53, 40000) {
			t.Errorf("DecodeUDP = %+v, %v", reply, err)
		}
	}
}

// TestICMPQueriesAreLaidOutByRFC792AndRFC950 checks the three requests of
// IPv4 and the echo of IPv6: type, identifier, sequence number, the data
// each type requires, and a checksum that sums the message to zero.
func TestICMPQueriesAreLaidOutByRFC792AndRFC950(t *testing.T) {
	noon := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for kind, dataLen := range map[uint8]int{ICMPv4Echo: 0, ICMPv4Timestamp: 12, ICMPv4MaskRequest: 4} {
		m := NewICMPQuery(kind, 0x1234, 7, noon).Marshal()
		if m[0] != kind || binary.BigEndian.Uint16(m[4:]) != 0x1234 || binary.BigEndian.Uint16(m[6:]) != 7 || len(m) != 8+dataLen {
			t.Errorf("type %d: % x", kind, m)
		}
		if Checksum(m) != 0 {
			t.Errorf("type %d: the checksum does not sum the message to zero", kind)
		}
	}
	// Noon is 43,200,000 milliseconds after midnight UT, 0293 2e00.
	ts := NewICMPQuery(ICMPv4Timestamp, 1, 1, noon).Marshal()
	if !bytes.Equal(ts[8:12], unhex(t, "02 93 2e 00")) {
		t.Errorf("originate timestamp = % x, want 02 93 2e 00", ts[8:12])
	}
	six := NewICMPQuery(ICMPv6Echo, 9, 1, noon).MarshalV6(scanner6, target6)
	if TransportChecksum(scanner6, target6, ProtoICMPv6, six) != 0 {
		t.Errorf("the ICMPv6 checksum does not cover the pseudo-header")
	}
}

func TestAnICMPReplyIsReadOnItsQuerysFlow(t *testing.T) {
	at := time.Unix(5, 0)
	for _, kind := range []uint8{ICMPv4EchoReply, ICMPv4TimestampReply, ICMPv4MaskReply} {
		message := NewICMPQuery(kind, 4242, 3, at).Marshal()
		reply, err := DecodeIP(in4(ProtoICMP, target4, scanner4, message), at)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Kind != KindICMPReply || reply.Flow != NewFlow(ProtoICMP, target4, 0, 4242) || reply.ICMPType != kind || reply.ICMPSeq != 3 {
			t.Errorf("type %d read as %+v", kind, reply)
		}
	}
	six, err := DecodeIP(in6(ProtoICMPv6, target6, scanner6, NewICMPQuery(ICMPv6EchoReply, 9, 2, at).MarshalV6(target6, scanner6)), at)
	if err != nil || six.Flow != NewFlow(ProtoICMPv6, target6, 0, 9) || six.Kind != KindICMPReply {
		t.Errorf("an ICMPv6 echo reply read as %+v, %v", six, err)
	}
	if got, want := six.Describe(scanner6), "ICMPv6 2001:db8::20 > 2001:db8::10 echo reply id=9 seq=2"; got != want {
		t.Errorf("Describe = %q, want %q", got, want)
	}
}

// TestAnErrorNamesTheFlowOfAnyProbeItQuotes covers the probes beside TCP:
// a datagram, an SCTP INIT, an echo request and a packet of a protocol
// with no ports, each quoted by a "destination unreachable" or a "time
// exceeded" message. An ICMPv6 message inside IPv4 counts as a protocol
// with no ports.
func TestAnErrorNamesTheFlowOfAnyProbeItQuotes(t *testing.T) {
	at := time.Unix(6, 0)
	cases := []struct {
		name  string
		proto uint8
		data  []byte
		want  Flow
	}{
		{"a datagram", ProtoUDP, UDPHeader{SrcPort: 40000, DstPort: 33434}.Marshal(scanner4, target4, nil), NewFlow(ProtoUDP, target4, 33434, 40000)},
		{"an INIT", ProtoSCTP, SCTPInit(40000, 80, 5), NewFlow(ProtoSCTP, target4, 80, 40000)},
		{"an echo request", ProtoICMP, NewICMPQuery(ICMPv4Echo, 4242, 1, at).Marshal(), NewFlow(ProtoICMP, target4, 0, 4242)},
		{"protocol 253", 253, nil, NewFlow(253, target4, 0, 0)},
		// ICMPv6 inside IPv4 is no query of this family: the IP protocol
		// scan sends it empty, and Linux reports it unreachable.
		{"protocol 58, empty", ProtoICMPv6, nil, NewFlow(ProtoICMPv6, target4, 0, 0)},
	}
	for _, c := range cases {
		sent := in4(c.proto, scanner4, target4, c.data)
		quoted := min(8, len(c.data))
		for _, kind := range []uint8{ICMPv4Unreachable, ICMPv4TimeExceeded} {
			reply, err := DecodeIP(in4(ProtoICMP, router4, scanner4, unreachableAbout(kind, 0, sent, IPv4HeaderLen, quoted)), at)
			if err != nil {
				t.Errorf("%s, type %d: %v", c.name, kind, err)
				continue
			}
			if reply.Flow != c.want || reply.From != router4 {
				t.Errorf("%s, type %d: flow %+v from %s, want %+v", c.name, kind, reply.Flow, reply.From, c.want)
			}
			if wantKind := map[uint8]Kind{ICMPv4Unreachable: KindUnreachable, ICMPv4TimeExceeded: KindTimeExceeded}[kind]; reply.Kind != wantKind {
				t.Errorf("%s, type %d: kind %d", c.name, kind, reply.Kind)
			}
		}
	}
	sent6 := in6(ProtoUDP, scanner6, target6, UDPHeader{SrcPort: 40000, DstPort: 33434}.Marshal(scanner6, target6, nil))
	reply, err := DecodeIP(in6(ProtoICMPv6, router4, scanner6, unreachableAbout(ICMPv6TimeExceeded, 0, sent6, IPv6HeaderLen, 8)), at)
	if err != nil || reply.Kind != KindTimeExceeded || reply.Flow != NewFlow(ProtoUDP, target6, 33434, 40000) {
		t.Errorf("an ICMPv6 time exceeded read as %+v, %v", reply, err)
	}
	want := "ICMPv6 192.0.2.1 > 2001:db8::10 time exceeded (type 3, code 0) about UDP [2001:db8::10]:40000 > [2001:db8::20]:33434"
	if got := reply.Describe(scanner6); got != want {
		t.Errorf("Describe = %q\nwant       %q", got, want)
	}
}

// TestACaptureHoldsEveryKindOfReply runs the new kinds through the reader
// of the packet filter device, as macOS and the BSD family deliver them.
func TestACaptureHoldsEveryKindOfReply(t *testing.T) {
	at := time.Unix(7, 0)
	frames := [][]byte{
		etherFrame(etherTypeIPv4, in4(ProtoSCTP, target4, scanner4, sctpAnswer(SCTPChunkAbort, 0, 9))),
		etherFrame(etherTypeIPv4, in4(ProtoUDP, target4, scanner4, UDPHeader{SrcPort: 53, DstPort: 40000}.Marshal(target4, scanner4, nil))),
		etherFrame(etherTypeIPv4, in4(ProtoICMP, target4, scanner4, NewICMPQuery(ICMPv4TimestampReply, 4242, 1, at).Marshal())),
		etherFrame(etherTypeIPv4, in4(ProtoICMP, router4, scanner4,
			unreachableAbout(ICMPv4TimeExceeded, 0, in4(ProtoUDP, scanner4, target4, make([]byte, 8)), IPv4HeaderLen, 8))),
	}
	var buf []byte
	for _, f := range frames {
		buf = append(buf, captured(f)...)
	}
	var kinds []Kind
	decodeCapture(buf, darwinLayout, LinkEthernet, at, func(r Reply) { kinds = append(kinds, r.Kind) })
	want := []Kind{KindSCTP, KindUDP, KindICMPReply, KindTimeExceeded}
	if len(kinds) != len(want) {
		t.Fatalf("read %v, want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Errorf("frame %d read as kind %d, want %d", i, kinds[i], want[i])
		}
	}
}
