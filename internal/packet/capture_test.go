package packet

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// darwinLayout is the header macOS puts before each captured frame, as
// bpf(4) gives it there: a time stamp of two 32-bit numbers, then the two
// lengths, then the length of the header, 18 bytes that the system pads to
// 20 so the frame begins on a multiple of four.
var darwinLayout = bpfLayout{offCaplen: 8, offHdrlen: 16, fixedLen: 18, alignment: 4}

// darwinHeaderLen is the header with its padding.
const darwinHeaderLen = 20

// captured writes one frame as the device returns it under darwinLayout,
// padded so the next header is aligned.
func captured(frame []byte) []byte {
	record := make([]byte, darwinHeaderLen, darwinLayout.align(darwinHeaderLen+len(frame)))
	binary.NativeEndian.PutUint32(record[0:], 1700000000) // seconds
	binary.NativeEndian.PutUint32(record[4:], 250000)     // microseconds
	binary.NativeEndian.PutUint32(record[8:], uint32(len(frame)))
	binary.NativeEndian.PutUint32(record[12:], uint32(len(frame)))
	binary.NativeEndian.PutUint16(record[16:], darwinHeaderLen)
	record = append(record, frame...)
	return record[:cap(record)]
}

// loopbackFrame is a packet as the loopback interface of macOS frames it:
// four bytes that name the address family, then the packet (LinkNull).
func loopbackFrame(family uint32, packet []byte) []byte {
	frame := binary.NativeEndian.AppendUint32(nil, family)
	return append(frame, packet...)
}

// etherFrame is a packet in an Ethernet frame of the given type.
func etherFrame(kind uint16, packet []byte) []byte {
	frame := make([]byte, etherOffType, etherHeaderLen+len(packet))
	frame = binary.BigEndian.AppendUint16(frame, kind)
	return append(frame, packet...)
}

// TestACaptureBufferIsReadFrameByFrame lays a buffer out as the packet
// filter device of macOS returns one: three frames of the loopback
// interface, of lengths that need three, none and one byte of padding. The
// second is no reply; the first and third must be read and delivered, which
// they are only when the lengths and the alignment are read rightly.
func TestACaptureBufferIsReadFrameByFrame(t *testing.T) {
	const familyIPv4, familyIPv6 = 2, 30
	synAck := loopbackFrame(familyIPv4, in4(ProtoTCP, target4, scanner4, answerTo(FlagSYN|FlagACK, target4, scanner4)))
	tunnelled := loopbackFrame(familyIPv4, in4(47, target4, scanner4, make([]byte, 8)))
	reset := loopbackFrame(familyIPv6, in6(ProtoTCP, target6, scanner6, answerTo(FlagRST|FlagACK, target6, scanner6)))
	// One odd byte on the second frame moves everything after it.
	tunnelled = append(tunnelled, 0)
	buf := bytes.Join([][]byte{captured(synAck), captured(tunnelled), captured(reset)}, nil)

	var frames int
	darwinLayout.frames(buf, func([]byte) { frames++ })
	if frames != 3 {
		t.Fatalf("%d frames were found in the buffer, want 3", frames)
	}
	var replies []Reply
	decodeCapture(buf, darwinLayout, LinkNull, time.Unix(9, 0), func(r Reply) { replies = append(replies, r) })
	if len(replies) != 2 {
		t.Fatalf("%d replies were read, want the SYN-ACK and the reset: %+v", len(replies), replies)
	}
	if replies[0].Flow != NewFlow(ProtoTCP, target4, 80, 40000) || !replies[0].TCP.Flags.Has(FlagSYN|FlagACK) {
		t.Errorf("the first reply = %+v", replies[0])
	}
	if replies[1].Flow != NewFlow(ProtoTCP, target6, 80, 40000) || !replies[1].TCP.Flags.Has(FlagRST) {
		t.Errorf("the second reply = %+v", replies[1])
	}
}

// TestACaptureBufferThatIsDamagedIsNotReadPastItsEnd gives the reader
// headers whose lengths point outside the buffer. Nothing may be delivered
// from them and nothing may be read out of bounds.
func TestACaptureBufferThatIsDamagedIsNotReadPastItsEnd(t *testing.T) {
	good := captured(loopbackFrame(2, in4(ProtoTCP, target4, scanner4, answerTo(FlagRST|FlagACK, target4, scanner4))))
	longFrame := bytes.Clone(good)
	binary.NativeEndian.PutUint32(longFrame[8:], 9000)
	shortHeader := bytes.Clone(good)
	binary.NativeEndian.PutUint16(shortHeader[16:], 4)
	for name, buf := range map[string][]byte{
		"a frame longer than the buffer":  longFrame,
		"a header shorter than its parts": shortHeader,
		"a buffer cut inside a header":    good[:10],
		"an empty buffer":                 nil,
	} {
		darwinLayout.frames(buf, func(frame []byte) { t.Errorf("%s: a frame of %d bytes was read", name, len(frame)) })
	}
	// A good frame before a damaged one is still read.
	var frames int
	darwinLayout.frames(append(bytes.Clone(good), longFrame...), func([]byte) { frames++ })
	if frames != 1 {
		t.Errorf("%d frames were read before the damage, want 1", frames)
	}
}

func TestThePacketIsFoundBehindEachLinkHeader(t *testing.T) {
	packet := in4(ProtoTCP, target4, scanner4, answerTo(FlagSYN|FlagACK, target4, scanner4))
	tagged := etherFrame(etherTypeVLAN, append([]byte{0x00, 0x64, 0x08, 0x00}, packet...))
	for name, c := range map[string]struct {
		link  LinkType
		frame []byte
	}{
		"no link header":        {LinkRaw, packet},
		"a loopback frame":      {LinkNull, loopbackFrame(2, packet)},
		"a loopback frame, net": {LinkLoop, append([]byte{0, 0, 0, 2}, packet...)},
		"an Ethernet frame":     {LinkEthernet, etherFrame(etherTypeIPv4, packet)},
		"a tagged frame":        {LinkEthernet, tagged},
	} {
		got, err := StripLink(c.link, c.frame)
		if err != nil || !bytes.Equal(got, packet) {
			t.Errorf("%s: StripLink = % x, %v", name, got, err)
		}
	}
	const addressResolution = 0x0806
	for name, c := range map[string]struct {
		link  LinkType
		frame []byte
	}{
		"address resolution":     {LinkEthernet, etherFrame(addressResolution, make([]byte, 28))},
		"an Ethernet frame cut":  {LinkEthernet, make([]byte, 10)},
		"a tag cut short":        {LinkEthernet, etherFrame(etherTypeVLAN, []byte{0, 1})},
		"a loopback frame cut":   {LinkNull, []byte{2, 0}},
		"a link type not read":   {LinkType(105), packet},
		"a tagged frame, not IP": {LinkEthernet, etherFrame(etherTypeVLAN, []byte{0, 1, 0x08, 0x06})},
	} {
		if got, err := StripLink(c.link, c.frame); err == nil {
			t.Errorf("%s: a packet was found: % x", name, got)
		}
	}
	if LinkType(105).Supported() || !LinkEthernet.Supported() {
		t.Error("Supported does not agree with StripLink")
	}
}
