package packet

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

// The vectors of this file were worked out by hand from the layouts of the
// RFCs each names, so that the code is held to the standards and not to
// itself. Each sum is written out beside its vector.

// unhex reads bytes written as hexadecimal with spaces between them.
func unhex(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.ReplaceAll(text, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestChecksumOfTheExampleInRFC1071 uses the eight bytes of RFC 1071
// section 3: their one's complement sum is ddf2 (the words 0001, f203,
// f4f5 and f6f7 add to 2ddf0, and the carry of 2 folds back in), so the
// checksum is its complement, 220d.
func TestChecksumOfTheExampleInRFC1071(t *testing.T) {
	data := unhex(t, "00 01 f2 03 f4 f5 f6 f7")
	if got := Checksum(data); got != 0x220d {
		t.Errorf("Checksum = %04x, want 220d", got)
	}
	// A last odd byte is the high half of a word (section 4.1): 0001 plus
	// f200 is f201, whose complement is 0dfe.
	if got := Checksum(data[:3]); got != 0x0dfe {
		t.Errorf("Checksum of three bytes = %04x, want 0dfe", got)
	}
	// Data that holds its own checksum sums to zero.
	if got := Checksum(append(data, 0x22, 0x0d)); got != 0 {
		t.Errorf("Checksum over data and its checksum = %04x, want 0", got)
	}
}

// ipv4Vector is an IPv4 header (RFC 791 section 3.1) from 192.168.0.1 to
// 192.168.0.199: 115 bytes in all, don't fragment, a time to live of 64,
// protocol 17. Its words, the checksum left out, are 4500, 0073, 0000,
// 4000, 4011, c0a8, 0001, c0a8 and 00c7; they add to 2479c, which folds to
// 479e, and the complement of that is b861.
const ipv4Vector = "45 00 00 73 00 00 40 00 40 11 b8 61 c0 a8 00 01 c0 a8 00 c7"

func TestIPv4HeaderIsBuiltAndReadByTheLayoutOfRFC791(t *testing.T) {
	want := unhex(t, ipv4Vector)
	header := IPv4Header{
		DontFragment: true, TTL: 64, Protocol: 17,
		Src: netip.MustParseAddr("192.168.0.1"), Dst: netip.MustParseAddr("192.168.0.199"),
	}
	if got := header.Marshal(0x73 - IPv4HeaderLen); !bytes.Equal(got, want) {
		t.Errorf("Marshal = % x\nwant      % x", got, want)
	}
	read, data, err := ParseIPv4(append(want, 0xaa, 0xbb))
	if err != nil {
		t.Fatal(err)
	}
	if read.Src != header.Src || read.Dst != header.Dst || read.TTL != 64 || read.Protocol != 17 ||
		!read.DontFragment || read.TotalLen != 0x73 || read.Checksum != 0xb861 {
		t.Errorf("ParseIPv4 = %+v", read)
	}
	if !bytes.Equal(data, []byte{0xaa, 0xbb}) {
		t.Errorf("data = % x, want the two bytes after the header", data)
	}
	if got := (IPv4Header{Src: header.Src, Dst: header.Dst}).Marshal(0)[ipv4OffTTL]; got != DefaultTTL {
		t.Errorf("a header given no time to live carries %d, want %d", got, DefaultTTL)
	}
}

func TestIPv4HeaderThatCannotBeReadIsRefused(t *testing.T) {
	whole := unhex(t, ipv4Vector)
	sixth := bytes.Clone(whole)
	sixth[0] = 0x65
	long := bytes.Clone(whole)
	long[0] = 0x4f // a header of 60 bytes in a packet of 20
	for name, packet := range map[string][]byte{"cut short": whole[:19], "version 6": sixth, "longer than the packet": long} {
		if _, _, err := ParseIPv4(packet); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}

func TestIPv4OptionsAreSteppedOver(t *testing.T) {
	packet := unhex(t, "46 00 00 1c 00 00 00 00 40 06 00 00 0a 00 00 01 0a 00 00 02 01 01 01 01 de ad be ef")
	header, data, err := ParseIPv4(packet)
	if err != nil {
		t.Fatal(err)
	}
	if header.Protocol != ProtoTCP || !bytes.Equal(data, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Errorf("header %+v, data % x", header, data)
	}
}

// ipv6Vector is an IPv6 header (RFC 8200 section 3) from 2001:db8::1 to
// 2001:db8::2: traffic class 0, flow label 0, 20 bytes of payload, next
// header 6 (TCP), hop limit 64.
const ipv6Vector = "60 00 00 00 00 14 06 40" +
	"20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01" +
	"20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 02"

func TestIPv6HeaderIsBuiltAndReadByTheLayoutOfRFC8200(t *testing.T) {
	want := unhex(t, ipv6Vector)
	header := IPv6Header{
		NextHeader: ProtoTCP, HopLimit: 64,
		Src: netip.MustParseAddr("2001:db8::1"), Dst: netip.MustParseAddr("2001:db8::2"),
	}
	if got := header.Marshal(20); !bytes.Equal(got, want) {
		t.Errorf("Marshal = % x\nwant      % x", got, want)
	}
	read, data, err := ParseIPv6(append(want, 1, 2, 3))
	if err != nil {
		t.Fatal(err)
	}
	if read.Src != header.Src || read.Dst != header.Dst || read.NextHeader != ProtoTCP || read.HopLimit != 64 || read.PayloadLen != 20 {
		t.Errorf("ParseIPv6 = %+v", read)
	}
	if len(data) != 3 {
		t.Errorf("data = % x, want the three bytes that were captured", data)
	}
	labelled := IPv6Header{TrafficClass: 0xab, FlowLabel: 0x12345, Src: header.Src, Dst: header.Dst}
	if got := labelled.Marshal(0)[:4]; !bytes.Equal(got, unhex(t, "6a b1 23 45")) {
		t.Errorf("version, class and label = % x, want 6a b1 23 45", got)
	}
	if _, _, err := ParseIPv6(want[:39]); err == nil {
		t.Error("a header cut short was read without an error")
	}
}

// The SYN of the two checksum tests (RFC 9293 section 3.1): from port 4660
// (1234) to port 80 (0050), sequence number 1, no acknowledgement, a header
// of five words with SYN set (5002), a window of 1024 (0400). Its words add
// to 6687.
//
// Over IPv4, from 192.0.2.1 to 192.0.2.2, the pseudo-header adds c000,
// 0201, c000, 0202, the protocol 0006 and the length 0014: 1841d. With the
// segment that is 1eaa4, which folds to eaa5; the checksum is 155a.
//
// Over IPv6, from 2001:db8::1 to 2001:db8::2 (RFC 8200 section 8.1), the
// pseudo-header adds 2001, 0db8 and 0001, then 2001, 0db8 and 0002, the
// length 0014 and the next header 0006: 5b8f. With the segment that is
// c216; the checksum is 3de9.
var synVector = TCPHeader{SrcPort: 0x1234, DstPort: 80, Seq: 1, Flags: FlagSYN, Window: 1024}

func TestTCPChecksumOverIPv4IsThatOfRFC9293(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	want := unhex(t, "12 34 00 50 00 00 00 01 00 00 00 00 50 02 04 00 15 5a 00 00")
	got := synVector.Marshal(src, dst)
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal = % x\nwant      % x", got, want)
	}
	if sum := TransportChecksum(src, dst, ProtoTCP, got); sum != 0 {
		t.Errorf("the checksum over a segment that holds its own = %04x, want 0", sum)
	}
	// An IPv4 address written as IPv6 is the same address on the wire.
	mapped := netip.AddrFrom16(src.As16())
	if again := synVector.Marshal(mapped, dst); !bytes.Equal(again, want) {
		t.Errorf("Marshal from %s = % x", mapped, again)
	}
}

func TestTCPChecksumOverIPv6IsThatOfRFC8200(t *testing.T) {
	src, dst := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	want := unhex(t, "12 34 00 50 00 00 00 01 00 00 00 00 50 02 04 00 3d e9 00 00")
	if got := synVector.Marshal(src, dst); !bytes.Equal(got, want) {
		t.Errorf("Marshal = % x\nwant      % x", got, want)
	}
}

// TestTCPHeaderWithItsOption checks the option a SYN carries (RFC 9293
// section 3.2): kind 2, length 4 and the size, after a header whose data
// offset then counts six words.
func TestTCPHeaderWithItsOption(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	header := synVector
	header.MSS = 1460
	segment := header.Marshal(src, dst)
	if len(segment) != 24 || segment[tcpOffDataOff] != 0x60 || !bytes.Equal(segment[20:], unhex(t, "02 04 05 b4")) {
		t.Fatalf("segment = % x", segment)
	}
	if sum := TransportChecksum(src, dst, ProtoTCP, segment); sum != 0 {
		t.Errorf("the checksum does not cover the option: %04x left over", sum)
	}
	read, data, err := ParseTCP(append(segment, 'h', 'i'))
	if err != nil {
		t.Fatal(err)
	}
	read.Checksum = 0
	if read != header || string(data) != "hi" {
		t.Errorf("ParseTCP = %+v with data %q, want %+v and \"hi\"", read, data, header)
	}
}

func TestTCPHeaderIsReadField(t *testing.T) {
	// A SYN-ACK from port 443 to port 50000: sequence 0x01020304,
	// acknowledging 0x0a0b0c0d, six words, a window of 0xfaf0, and its
	// options a no-operation, an option this code does not know (kind 8
	// would be a time stamp; here kind 0xfd of length 2) and the size 1380.
	segment := unhex(t, "01 bb c3 50 01 02 03 04 0a 0b 0c 0d 70 12 fa f0 be ef 00 07 01 fd 02 01 02 04 05 64")
	header, data, err := ParseTCP(segment)
	if err != nil {
		t.Fatal(err)
	}
	want := TCPHeader{SrcPort: 443, DstPort: 50000, Seq: 0x01020304, Ack: 0x0a0b0c0d,
		Flags: FlagSYN | FlagACK, Window: 0xfaf0, Checksum: 0xbeef, Urgent: 7, MSS: 1380}
	if header != want || len(data) != 0 {
		t.Errorf("ParseTCP = %+v, data % x\nwant       %+v", header, data, want)
	}
	if got := header.String(); got != "SYN-ACK seq=16909060 ack=168496141 win=64240 mss=1380" {
		t.Errorf("String = %q", got)
	}
}

func TestTCPHeaderThatCannotBeReadIsRefused(t *testing.T) {
	whole := synVector.Marshal(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"))
	small := bytes.Clone(whole)
	small[tcpOffDataOff] = 0x40 // four words: less than a header
	long := bytes.Clone(whole)
	long[tcpOffDataOff] = 0x80 // eight words in a segment of five
	for name, segment := range map[string][]byte{"cut short": whole[:19], "offset too small": small, "offset past the end": long} {
		if _, _, err := ParseTCP(segment); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}

func TestMalformedOptionsGiveNoSize(t *testing.T) {
	for name, options := range map[string]string{
		"a length of zero":       "08 00 02 04 05 b4",
		"a length past the end":  "08 0a 02 04",
		"the list ended earlier": "00 02 04 05 b4",
		"one byte of an option":  "02",
	} {
		if got := mssOption(unhex(t, options)); got != 0 {
			t.Errorf("%s: a size of %d was read", name, got)
		}
	}
}

func TestFlagsAreNamed(t *testing.T) {
	for flags, want := range map[TCPFlags]string{
		FlagSYN: "SYN", FlagSYN | FlagACK: "SYN-ACK", FlagRST | FlagACK: "RST-ACK", FlagRST: "RST",
		FlagFIN | FlagPSH | FlagACK: "FIN-PSH-ACK", 0: "none",
	} {
		if got := flags.String(); got != want {
			t.Errorf("%08b is named %q, want %q", uint8(flags), got, want)
		}
	}
}
