package names

import (
	"bytes"
	"strings"
	"testing"
)

// mdnsAnswer is a multicast DNS answer written out by hand for the
// address 127.0.0.1. It holds three pointer records and uses name
// compression the way real responders do. The first two bytes are the
// identifier, which a test sets to match its question.
//
// The numbers on the right are each part's offset in the message, which
// the compression pointers refer to.
var mdnsAnswer = join(
	[]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00}, // 0: an answer with three records

	// The name the device claims for its address.
	[]byte("\x011\x010\x010\x03127\x07in-addr\x04arpa\x00"),            // 12: 1.0.0.127.in-addr.arpa
	[]byte{0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x12}, // 36: PTR, Internet, 10 s, 18 bytes
	[]byte("\x0aprinter-3f\x05local\x00"),                              // 46: printer-3f.local ("local" is at 57)

	// The first service type it announces.
	[]byte("\x09_services\x07_dns-sd\x04_udp\xc0\x39"),                 // 64: _services._dns-sd._udp + "local" at 57
	[]byte{0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x0c}, // 89: PTR, Internet, 10 s, 12 bytes
	[]byte("\x04_ipp\x04_tcp\xc0\x39"),                                 // 99: _ipp._tcp + "local"

	// The second, its owner written as a pointer to the name at 64.
	[]byte{0xc0, 0x40}, // 111
	[]byte{0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x0d}, // 113: PTR, Internet, 10 s, 13 bytes
	[]byte("\x05_http\x04_tcp\xc0\x39"),                                // 123: _http._tcp + "local"
)

func TestBuildQueryWritesTheQuestionByTheBook(t *testing.T) {
	got, err := buildQuery(0x1234, "1.0.0.127.in-addr.arpa", "_services._dns-sd._udp.local")
	if err != nil {
		t.Fatal(err)
	}
	want := join(
		[]byte{0x12, 0x34, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // a query with two questions
		[]byte("\x011\x010\x010\x03127\x07in-addr\x04arpa\x00"),
		[]byte{0x00, 0x0c, 0x80, 0x01}, // PTR, Internet, answer by unicast
		[]byte("\x09_services\x07_dns-sd\x04_udp\x05local\x00"),
		[]byte{0x00, 0x0c, 0x80, 0x01},
	)
	if !bytes.Equal(got, want) {
		t.Errorf("query:\n% x\nwant:\n% x", got, want)
	}
}

func TestBuildQueryRefusesNamesThatCannotBeWritten(t *testing.T) {
	for _, name := range []string{"", "a..b", ".", strings.Repeat("x", maxLabelLen+1) + ".local", strings.Repeat("abcdefg.", 40) + "local"} {
		if _, err := buildQuery(1, name); err == nil {
			t.Errorf("a question for %q was written", name)
		}
	}
}

func TestParseAnswerReadsCompressedNames(t *testing.T) {
	records, ok := parseAnswer(mdnsAnswer, 0)
	if !ok || len(records) != 3 {
		t.Fatalf("read %d records, ok %v; want 3", len(records), ok)
	}
	want := []struct{ owner, target string }{
		{"1.0.0.127.in-addr.arpa", "printer-3f.local"},
		{"_services._dns-sd._udp.local", "_ipp._tcp.local"},
		{"_services._dns-sd._udp.local", "_http._tcp.local"},
	}
	for i, record := range records {
		if record.kind != typePTR || record.class != classInternet {
			t.Errorf("record %d has type %d and class %d", i, record.kind, record.class)
		}
		if !sameName(record.owner, want[i].owner) {
			t.Errorf("record %d belongs to %q; want %q", i, record.owner, want[i].owner)
		}
		target, ok := pointerTarget(mdnsAnswer, record)
		if !ok || !sameName(target, want[i].target) {
			t.Errorf("record %d names %q, ok %v; want %q", i, target, ok, want[i].target)
		}
	}
}

func TestParseAnswerRefusesWhatIsNotTheAnswer(t *testing.T) {
	if _, ok := parseAnswer(mdnsAnswer, 0x4242); ok {
		t.Error("an answer with another identifier was accepted")
	}
	question := append([]byte(nil), mdnsAnswer...)
	question[2] = 0x00 // clear the flag that marks an answer
	if _, ok := parseAnswer(question, 0); ok {
		t.Error("a question was accepted as an answer")
	}
	if _, ok := parseAnswer(nil, 0); ok {
		t.Error("an empty datagram was accepted")
	}
}

func TestParseAnswerSkipsARepeatedQuestion(t *testing.T) {
	// A device that answers an ordinary resolver repeats the question
	// before its records (RFC 6762 section 6.7).
	answer := join(
		[]byte{0x00, 0x07, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, // one question, one record
		[]byte("\x011\x010\x010\x03127\x07in-addr\x04arpa\x00"),                        // 12: the question's name
		[]byte{0x00, 0x0c, 0x00, 0x01},                                                 // PTR, Internet
		[]byte{0xc0, 0x0c},                                                             // the record's owner: the name at 12
		[]byte{0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x0c},
		[]byte("\x04desk\x05local\x00"),
	)
	records, ok := parseAnswer(answer, 7)
	if !ok || len(records) != 1 || !sameName(records[0].owner, "1.0.0.127.IN-ADDR.ARPA") {
		t.Fatalf("records %+v, ok %v", records, ok)
	}
	if target, ok := pointerTarget(answer, records[0]); !ok || !sameName(target, "desk.local") {
		t.Errorf("the record names %q, ok %v", target, ok)
	}
}

func TestReadNameRefusesPointersThatDoNotGoBackwards(t *testing.T) {
	header := make([]byte, headerLen)
	hostile := map[string][]byte{
		"a pointer to itself":        join(header, []byte{0xc0, 0x0c}),
		"a pointer forwards":         join(header, []byte{0xc0, 0x0e}, []byte("\x01a\x00")),
		"two pointers in a circle":   join(header, []byte{0xc0, 0x0e, 0xc0, 0x0c}),
		"a pointer past the end":     join(header, []byte{0xc0, 0xff}),
		"half a pointer":             join(header, []byte{0xc0}),
		"a label past the end":       join(header, []byte("\x09short")),
		"a label with no end":        join(header, []byte("\x03abc")),
		"a label of a reserved kind": join(header, []byte{0x80, 0x01, 0x00}),
	}
	for name, message := range hostile {
		start := headerLen
		if name == "two pointers in a circle" {
			start = headerLen + pointerLen
		}
		if labels, _, ok := readName(message, start); ok {
			t.Errorf("%s was read as %q", name, labels)
		}
	}
}

func TestReadNameRefusesANameLongerThanTheLimit(t *testing.T) {
	message := make([]byte, headerLen)
	for range 5 {
		message = append(message, maxLabelLen)
		message = append(message, strings.Repeat("x", maxLabelLen)...)
	}
	message = append(message, 0)
	if _, _, ok := readName(message, headerLen); ok {
		t.Error("a name of 320 bytes was accepted")
	}
}

func TestParseAnswerNeverReadsPastACutOffMessage(t *testing.T) {
	// Every prefix of a real answer is a message some device could send.
	// None may panic; a prefix that ends inside a record keeps the records
	// before it.
	for length := range len(mdnsAnswer) {
		records, _ := parseAnswer(mdnsAnswer[:length], 0)
		for _, record := range records {
			pointerTarget(mdnsAnswer[:length], record)
		}
	}
	records, ok := parseAnswer(mdnsAnswer[:100], 0)
	if !ok || len(records) != 1 {
		t.Errorf("an answer cut inside its second record gave %d records, ok %v; want the first", len(records), ok)
	}
}

func FuzzParseAnswer(f *testing.F) {
	f.Add(mdnsAnswer)
	f.Add(nodeStatusAnswer)
	f.Add([]byte{0x00, 0x00, 0x84, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc0, 0x0c})
	f.Fuzz(func(t *testing.T, message []byte) {
		id := uint16(0)
		if len(message) >= 2 {
			id = uint16(message[0])<<8 | uint16(message[1])
		}
		records, _ := parseAnswer(message, id)
		for _, record := range records {
			if record.data+record.length > len(message) {
				t.Fatalf("a record's data runs past the message: %+v", record)
			}
			pointerTarget(message, record)
		}
		parseNodeStatus(message, id)
	})
}
