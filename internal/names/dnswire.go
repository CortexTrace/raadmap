package names

import (
	"encoding/binary"
	"errors"
	"strings"
)

// This file reads and writes the few parts of a DNS message (RFC 1035
// section 4) that a multicast DNS question and its answer use. It is
// written for answers from a device nobody vouches for: every length is
// checked against the message before it is used, and a name's compression
// pointers may only point backwards, so no message can make the reader
// loop or read past its end.

// The layout of a DNS message.
const (
	// headerLen is the length of the fixed header: an identifier, the
	// flags and four counts, two bytes each.
	headerLen = 12
	// flagResponse is set in the flags of an answer.
	flagResponse = 0x8000
	// questionTailLen is what follows a question's name: type and class.
	questionTailLen = 4
	// recordTailLen is what follows a record's name before its data:
	// type, class, time to live and the data's length.
	recordTailLen = 10
	// maxLabelLen is the longest one label of a name may be, and
	// maxNameLen the longest a whole name may be on the wire.
	maxLabelLen = 63
	maxNameLen  = 255
	// pointerMask marks a byte that starts a compression pointer, and
	// pointerLen is a pointer's length.
	pointerMask = 0xc0
	pointerLen  = 2
	// labelSeparator joins a name's labels when it is written as text.
	labelSeparator = "."
)

// Record types and classes used here.
const (
	// typePTR is a pointer record: a name that names another name.
	typePTR = 12
	// classInternet is the Internet class.
	classInternet = 1
	// classMask removes the top bit of a class, which multicast DNS uses
	// for other purposes in questions and in records (RFC 6762 sections
	// 18.12 and 18.13).
	classMask = 0x7fff
	// unicastResponse is that top bit in a question: the answer is wanted
	// by unicast (RFC 6762 section 5.4).
	unicastResponse = 0x8000
)

// errName marks a name that cannot be written in a question.
var errName = errors.New("the name cannot be written in a DNS question")

// record is one resource record of an answer.
type record struct {
	// owner is the name the record belongs to, as its labels.
	owner []string
	// kind and class are the record's type and class, the class without
	// its top bit.
	kind  uint16
	class uint16
	// data is where the record's data starts in the message, and length
	// how long it is.
	data   int
	length int
}

// buildQuery writes a question message that asks for the pointer records
// of each name, answers wanted by unicast.
func buildQuery(id uint16, names ...string) ([]byte, error) {
	message := make([]byte, headerLen, headerLen+len(names)*(maxNameLen+questionTailLen))
	binary.BigEndian.PutUint16(message[0:], id)
	binary.BigEndian.PutUint16(message[4:], uint16(len(names)))
	for _, name := range names {
		var err error
		if message, err = appendName(message, name); err != nil {
			return nil, err
		}
		message = binary.BigEndian.AppendUint16(message, typePTR)
		message = binary.BigEndian.AppendUint16(message, classInternet|unicastResponse)
	}
	return message, nil
}

// appendName writes a dotted name as length-prefixed labels and the empty
// label that ends it.
func appendName(message []byte, name string) ([]byte, error) {
	start := len(message)
	for label := range strings.SplitSeq(name, labelSeparator) {
		if label == "" || len(label) > maxLabelLen {
			return nil, errName
		}
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	message = append(message, 0)
	if len(message)-start > maxNameLen {
		return nil, errName
	}
	return message, nil
}

// parseAnswer reads the records of an answer to the question with this
// identifier. It reports false for anything that is not such an answer:
// too short, a question, another identifier, or malformed.
func parseAnswer(message []byte, id uint16) ([]record, bool) {
	if len(message) < headerLen || binary.BigEndian.Uint16(message[0:]) != id {
		return nil, false
	}
	if binary.BigEndian.Uint16(message[2:])&flagResponse == 0 {
		return nil, false
	}
	questions := int(binary.BigEndian.Uint16(message[4:]))
	// The answer, authority and additional sections hold records in the
	// same layout; a device may put what was asked for in any of them.
	records := int(binary.BigEndian.Uint16(message[6:])) + int(binary.BigEndian.Uint16(message[8:])) + int(binary.BigEndian.Uint16(message[10:]))
	offset := headerLen
	for range questions {
		_, next, ok := readName(message, offset)
		if !ok || next+questionTailLen > len(message) {
			return nil, false
		}
		offset = next + questionTailLen
	}
	var found []record
	for range records {
		r, next, ok := readRecord(message, offset)
		if !ok {
			// Keep what was read before the damage; a cut-off answer still
			// says something.
			return found, len(found) > 0
		}
		found = append(found, r)
		offset = next
	}
	return found, true
}

// readRecord reads the record that starts at offset and returns where the
// next one starts.
func readRecord(message []byte, offset int) (record, int, bool) {
	owner, next, ok := readName(message, offset)
	if !ok || next+recordTailLen > len(message) {
		return record{}, 0, false
	}
	r := record{
		owner:  owner,
		kind:   binary.BigEndian.Uint16(message[next:]),
		class:  binary.BigEndian.Uint16(message[next+2:]) & classMask,
		data:   next + recordTailLen,
		length: int(binary.BigEndian.Uint16(message[next+8:])),
	}
	if r.data+r.length > len(message) {
		return record{}, 0, false
	}
	return r, r.data + r.length, true
}

// readName reads the name that starts at offset, following compression
// pointers (RFC 1035 section 4.1.4), and returns its labels and the offset
// just past the name where it was written. A pointer must point to
// somewhere earlier in the message than the pointer itself, so every jump
// moves backwards and the reading always ends.
func readName(message []byte, offset int) (labels []string, next int, ok bool) {
	length := 0
	jumped := false
	for {
		if offset >= len(message) {
			return nil, 0, false
		}
		size := int(message[offset])
		switch {
		case size == 0:
			if !jumped {
				next = offset + 1
			}
			return labels, next, true
		case size&pointerMask == pointerMask:
			if offset+pointerLen > len(message) {
				return nil, 0, false
			}
			target := int(binary.BigEndian.Uint16(message[offset:]) &^ (pointerMask << 8))
			if target >= offset {
				return nil, 0, false
			}
			if !jumped {
				next, jumped = offset+pointerLen, true
			}
			offset = target
		case size > maxLabelLen:
			return nil, 0, false
		default:
			if offset+1+size > len(message) {
				return nil, 0, false
			}
			length += size + 1
			if length >= maxNameLen {
				return nil, 0, false
			}
			labels = append(labels, string(message[offset+1:offset+1+size]))
			offset += 1 + size
		}
	}
}

// pointerTarget reads the name a pointer record's data holds. The data
// must be exactly one name.
func pointerTarget(message []byte, r record) ([]string, bool) {
	labels, next, ok := readName(message, r.data)
	if !ok || next != r.data+r.length {
		return nil, false
	}
	return labels, true
}

// sameName reports whether two names are the same, whatever the case of
// their letters, as DNS names compare.
func sameName(labels []string, dotted string) bool {
	return strings.EqualFold(strings.Join(labels, labelSeparator), dotted)
}
