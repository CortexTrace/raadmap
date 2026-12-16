package output

import (
	"strings"
	"testing"
)

// This file tests the block the text report writes for a service nothing
// specific matched.

func TestSameAnswerToSeveralProbesIsQuotedOnce(t *testing.T) {
	refusal := []byte("HTTP/1.1 400 Bad Request\r\n\r\n")
	rec := Record{Host: "127.0.0.1", IP: "127.0.0.1", Port: 9000, Protocol: ProtocolTCP, State: StateOpen, Service: ServiceUnknown,
		Answers: []Evidence{
			*NewEvidence("redis-info", false, refusal),
			*NewEvidence("greeting", false, []byte("hello\n")),
			*NewEvidence("memcached-version", false, refusal),
			*NewEvidence("redis-info", true, refusal),
		}}
	text := textOf(t, Report{Records: []Record{rec}}, TextOptions{})
	wantLines(t, text, "probes redis-info, memcached-version:", "probe greeting:", "probe redis-info, inside TLS:")
	if got := strings.Count(text, "400 Bad Request"); got != 2 {
		t.Errorf("the answer is quoted %d times, want once in plain text and once inside TLS", got)
	}
	if strings.Index(text, "probes redis-info, memcached-version:") > strings.Index(text, "probe greeting:") {
		t.Error("answers are not in the order first received")
	}
}

func TestOversizedAnswerIsCut(t *testing.T) {
	rec := Record{Host: "127.0.0.1", IP: "127.0.0.1", Port: 9000, Protocol: ProtocolTCP, State: StateOpen, Service: ServiceUnknown,
		Answers: []Evidence{{Probe: "greeting", Data: strings.Repeat("A", textAnswerLimit*3)}}}
	text := textOf(t, Report{Records: []Record{rec}}, TextOptions{Detail: DetailFull})
	if got := strings.Count(text, "A"); got > textAnswerLimit+len("Answers are quoted") {
		t.Errorf("%d characters of an oversized answer were printed, limit %d", got, textAnswerLimit)
	}
	wantLines(t, text, strings.TrimSpace(truncationMark))
}
