package packet

import (
	"encoding/binary"
	"time"
)

// This file reads what a Berkeley Packet Filter device returns. It is
// written without the device, from the layout bpf(4) documents, so it is
// compiled and tested on every system; bpf_bsd.go opens the device.
//
// One read of the device returns a buffer of captured frames. Each frame
// is preceded by a header that says how long the header itself is and how
// many bytes of the frame were captured, and each header starts at a
// multiple of the system's alignment. bpf(4) gives the header as:
//
//	a time stamp
//	bh_caplen   32 bits  the bytes of the frame that were captured
//	bh_datalen  32 bits  the bytes the frame had on the wire
//	bh_hdrlen   16 bits  the length of this header, padding included
//
// The size of the time stamp, and so where the lengths are, differs
// between systems, as does the alignment. Both are the device's to say.

// bpfLayout is where the fields of the header are on one system.
type bpfLayout struct {
	// offCaplen and offHdrlen are the positions of bh_caplen and bh_hdrlen
	// in the header; fixedLen is the least a header can be.
	offCaplen, offHdrlen, fixedLen int
	// alignment is what each header's position is a multiple of.
	alignment int
}

// align rounds a length up to the layout's alignment, as the
// BPF_WORDALIGN macro of bpf(4) does.
func (l bpfLayout) align(n int) int {
	return (n + l.alignment - 1) &^ (l.alignment - 1)
}

// frames calls yield with each frame captured in a buffer the device
// returned. The fields are in the byte order of the machine. A header that
// runs past the buffer ends the reading: what follows cannot be trusted.
func (l bpfLayout) frames(buf []byte, yield func(frame []byte)) {
	for len(buf) >= l.fixedLen {
		captured := int(binary.NativeEndian.Uint32(buf[l.offCaplen:]))
		header := int(binary.NativeEndian.Uint16(buf[l.offHdrlen:]))
		if header < l.fixedLen || header+captured > len(buf) {
			return
		}
		yield(buf[header : header+captured])
		next := l.align(header + captured)
		if next >= len(buf) {
			return
		}
		buf = buf[next:]
	}
}

// decodeCapture reads every frame of a buffer as a reply and passes on
// those that could be one.
func decodeCapture(buf []byte, layout bpfLayout, link LinkType, at time.Time, deliver func(Reply)) {
	layout.frames(buf, func(frame []byte) {
		ip, err := StripLink(link, frame)
		if err != nil {
			return
		}
		if reply, err := DecodeIP(ip, at); err == nil {
			deliver(reply)
		}
	})
}
