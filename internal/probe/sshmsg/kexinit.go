package sshmsg

import (
	"encoding/binary"
	"errors"
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Binary packet and KEXINIT layout (RFC 4253 s6 and s7.1, RFC 4251 s5).
const (
	// MsgKexInit is the message number of SSH_MSG_KEXINIT.
	MsgKexInit = 20
	// lengthBytes is the size of a uint32 length field.
	lengthBytes = 4
	// paddingLengthBytes is the size of the padding_length field.
	paddingLengthBytes = 1
	// cookieBytes is the size of the random cookie that opens KEXINIT.
	cookieBytes = 16
	// minPaddingBytes is the least padding a packet carries (RFC 4253 s6).
	minPaddingBytes = 4
	// MaxPacketBytes is the largest packet RaadMap accepts; RFC 4253 s6.1
	// requires every implementation to handle packets up to this size.
	MaxPacketBytes = 35000
)

// Bounds on what is reported from one KEXINIT.
const (
	// MaxNames is how many names of one list are kept.
	MaxNames = 64
	// MaxNameBytes is the longest algorithm name (RFC 4251 s6).
	MaxNameBytes = 64
)

// Errors returned for a message that cannot be read.
var (
	// ErrShort reports that the data ends before the packet does.
	ErrShort = errors.New("ssh packet is incomplete")
	// ErrMalformed reports a packet whose lengths contradict each other.
	ErrMalformed = errors.New("ssh packet is malformed")
	// ErrNotKexInit reports a first packet that is not SSH_MSG_KEXINIT.
	ErrNotKexInit = errors.New("first ssh packet is not a key exchange initialisation")
)

// KexInit holds the algorithm name-lists of a server's SSH_MSG_KEXINIT,
// each in the server's order of preference.
type KexInit struct {
	// KeyExchange lists the key exchange methods.
	KeyExchange []string
	// HostKeys lists the server host key algorithms.
	HostKeys []string
	// CiphersIn and CiphersOut list the encryption algorithms for data
	// sent by the client and by the server.
	CiphersIn  []string
	CiphersOut []string
	// MACsIn and MACsOut list the integrity algorithms, likewise.
	MACsIn  []string
	MACsOut []string
	// CompressionIn and CompressionOut list the compression algorithms.
	CompressionIn  []string
	CompressionOut []string
}

// PacketComplete reports whether data starts with one whole binary packet,
// or with a length field that can never be satisfied. A reader uses it to
// know when to stop waiting for more bytes.
func PacketComplete(data []byte) bool {
	if len(data) < lengthBytes {
		return false
	}
	length := binary.BigEndian.Uint32(data)
	return length > MaxPacketBytes || uint32(len(data)-lengthBytes) >= length
}

// ParseKexInit reads the first binary packet in data, which must be an
// unencrypted SSH_MSG_KEXINIT as a server sends straight after its
// identification string.
func ParseKexInit(data []byte) (KexInit, error) {
	payload, err := packetPayload(data)
	if err != nil {
		return KexInit{}, err
	}
	if len(payload) < 1+cookieBytes || payload[0] != MsgKexInit {
		return KexInit{}, ErrNotKexInit
	}
	r := reader{data: payload[1+cookieBytes:]}
	var k KexInit
	for _, list := range []*[]string{
		&k.KeyExchange, &k.HostKeys, &k.CiphersIn, &k.CiphersOut,
		&k.MACsIn, &k.MACsOut, &k.CompressionIn, &k.CompressionOut,
	} {
		if *list, err = r.nameList(); err != nil {
			return KexInit{}, err
		}
	}
	return k, nil
}

// packetPayload returns the payload of the binary packet that data starts
// with: uint32 packet_length, byte padding_length, payload, padding.
func packetPayload(data []byte) ([]byte, error) {
	if len(data) < lengthBytes+paddingLengthBytes {
		return nil, ErrShort
	}
	length := int(binary.BigEndian.Uint32(data))
	padding := int(data[lengthBytes])
	if length > MaxPacketBytes || length < paddingLengthBytes+padding || padding < minPaddingBytes {
		return nil, ErrMalformed
	}
	if len(data)-lengthBytes < length {
		return nil, ErrShort
	}
	return data[lengthBytes+paddingLengthBytes : lengthBytes+length-padding], nil
}

// reader walks the fields of a payload.
type reader struct {
	data []byte
}

// nameList reads one name-list: a uint32 length, then that many bytes of
// comma-separated names (RFC 4251 s5). Names that are not valid are left
// out, and at most MaxNames are kept.
func (r *reader) nameList() ([]string, error) {
	if len(r.data) < lengthBytes {
		return nil, ErrShort
	}
	length := binary.BigEndian.Uint32(r.data)
	if uint64(length) > uint64(len(r.data)-lengthBytes) {
		return nil, ErrShort
	}
	raw := string(r.data[lengthBytes : lengthBytes+int(length)])
	r.data = r.data[lengthBytes+int(length):]
	if raw == "" {
		return nil, nil
	}
	var names []string
	for _, name := range strings.Split(raw, ",") {
		if len(names) >= MaxNames {
			break
		}
		if safetext.Token(name, MaxNameBytes, ",") {
			names = append(names, name)
		}
	}
	return names, nil
}

// Union returns the names of first followed by the names of second that
// first does not already hold. It merges the two directions of a list (a
// server almost always offers the same algorithms both ways).
func Union(first, second []string) []string {
	out := append([]string(nil), first...)
	seen := make(map[string]bool, len(first))
	for _, name := range first {
		seen[name] = true
	}
	for _, name := range second {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}
