package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

// This file writes and reads the SCTP packets of the SCTP scans, by the
// layout of RFC 9260 section 3: a common header of twelve bytes, then
// chunks, each with a type, flags and a length.

// Sizes and positions of the SCTP common header and chunk header.
const (
	// SCTPHeaderLen is the common header: two ports, the verification tag
	// and the checksum.
	SCTPHeaderLen = 12
	// sctpChunkHeaderLen is a chunk's type, flags and length.
	sctpChunkHeaderLen = 4
	// sctpInitLen is an INIT chunk with no optional parameter: its header,
	// then the initiate tag, the receiver window, the two stream counts and
	// the initial TSN (RFC 9260 section 3.3.2).
	sctpInitLen = 20

	sctpOffSrcPort  = 0
	sctpOffDstPort  = 2
	sctpOffTag      = 4
	sctpOffChecksum = 8
)

// The chunk types RaadMap sends or reads (RFC 9260 section 3.2).
const (
	// SCTPChunkInit opens an association.
	SCTPChunkInit = 1
	// SCTPChunkInitAck accepts an INIT: the port has a listener.
	SCTPChunkInitAck = 2
	// SCTPChunkAbort ends an association, or refuses one that no listener
	// would take.
	SCTPChunkAbort = 6
)

// SCTPFlagT is the T bit of an ABORT chunk: set when the sender had no
// association and reflected the verification tag of the packet it answers
// (RFC 9260 section 3.3.7).
const SCTPFlagT = 0x01

// What an INIT of RaadMap's offers: a receiver window of 64 KiB and the one
// stream each way that every endpoint must support. They are the values of
// an ordinary client; the scan never completes the association, so they
// commit nothing.
const (
	sctpWindow  = 65536
	sctpStreams = 1
)

// castagnoli is the table of the CRC32c checksum SCTP uses (RFC 9260
// section 6.8 and appendix A).
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// SCTPHeader is the common header of an SCTP packet and the first chunk it
// carries, which is all a scan needs to read.
type SCTPHeader struct {
	// SrcPort and DstPort are the two ends of the packet.
	SrcPort, DstPort uint16
	// Tag is the verification tag of the common header.
	Tag uint32
	// Chunk and ChunkFlags are the type and flags of the first chunk.
	Chunk, ChunkFlags uint8
}

// SCTPInit returns a whole SCTP packet holding one INIT chunk from srcPort
// to dstPort, with initiate as the INIT's initiate tag and as its initial
// TSN. The common header's verification tag is zero, as an INIT's must be
// (RFC 9260 section 8.5.1), and the checksum is filled in.
func SCTPInit(srcPort, dstPort uint16, initiate uint32) []byte {
	b := make([]byte, SCTPHeaderLen+sctpInitLen)
	binary.BigEndian.PutUint16(b[sctpOffSrcPort:], srcPort)
	binary.BigEndian.PutUint16(b[sctpOffDstPort:], dstPort)
	chunk := b[SCTPHeaderLen:]
	chunk[0] = SCTPChunkInit
	binary.BigEndian.PutUint16(chunk[2:], sctpInitLen)
	binary.BigEndian.PutUint32(chunk[4:], initiate)
	binary.BigEndian.PutUint32(chunk[8:], sctpWindow)
	binary.BigEndian.PutUint16(chunk[12:], sctpStreams)
	binary.BigEndian.PutUint16(chunk[14:], sctpStreams)
	binary.BigEndian.PutUint32(chunk[16:], initiate)
	SealSCTP(b)
	return b
}

// SealSCTP writes the checksum of a whole SCTP packet into its common
// header. The checksum is CRC32c over the packet with the field at zero,
// written least significant byte first, as the sample code of RFC 9260
// appendix A places it; it covers no pseudo-header.
func SealSCTP(packet []byte) {
	binary.LittleEndian.PutUint32(packet[sctpOffChecksum:], 0)
	binary.LittleEndian.PutUint32(packet[sctpOffChecksum:], crc32.Checksum(packet, castagnoli))
}

// SCTPChecksumGood reports whether a whole SCTP packet carries the checksum
// of its contents.
func SCTPChecksumGood(packet []byte) bool {
	if len(packet) < SCTPHeaderLen {
		return false
	}
	copied := append([]byte(nil), packet...)
	stated := binary.LittleEndian.Uint32(copied[sctpOffChecksum:])
	binary.LittleEndian.PutUint32(copied[sctpOffChecksum:], 0)
	return crc32.Checksum(copied, castagnoli) == stated
}

// errShortSCTP is returned for bytes too few to hold an SCTP common header
// and a chunk header.
var errShortSCTP = errors.New("packet: too short for an SCTP header and a chunk")

// ParseSCTP reads the common header and the first chunk's header of a
// packet. Like ParseTCP it does not verify the checksum.
func ParseSCTP(packet []byte) (SCTPHeader, error) {
	if len(packet) < SCTPHeaderLen+sctpChunkHeaderLen {
		return SCTPHeader{}, errShortSCTP
	}
	return SCTPHeader{
		SrcPort:    binary.BigEndian.Uint16(packet[sctpOffSrcPort:]),
		DstPort:    binary.BigEndian.Uint16(packet[sctpOffDstPort:]),
		Tag:        binary.BigEndian.Uint32(packet[sctpOffTag:]),
		Chunk:      packet[SCTPHeaderLen],
		ChunkFlags: packet[SCTPHeaderLen+1],
	}, nil
}

// chunkNames gives the chunks a trace names.
var chunkNames = map[uint8]string{SCTPChunkInit: "INIT", SCTPChunkInitAck: "INIT-ACK", SCTPChunkAbort: "ABORT"}

// String describes the header for a trace: the first chunk, then the tag.
func (h SCTPHeader) String() string {
	name, known := chunkNames[h.Chunk]
	if !known {
		name = fmt.Sprintf("chunk %d", h.Chunk)
	}
	text := fmt.Sprintf("%s vtag=%d", name, h.Tag)
	if h.Chunk == SCTPChunkAbort && h.ChunkFlags&SCTPFlagT != 0 {
		text += " T"
	}
	return text
}
