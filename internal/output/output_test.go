package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestQuoteRoundTrip(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	back, err := Unquote(Quote(all))
	if err != nil || !bytes.Equal(back, all) {
		t.Fatalf("round trip failed: %v", err)
	}
	if got := Quote([]byte("A\r\n\x00\\")); got != `A\r\n\x00\\` {
		t.Errorf("Quote = %q", got)
	}
}

func TestEvidenceIsTruncatedAndLabelled(t *testing.T) {
	ev := NewEvidence("http-get", true, bytes.Repeat([]byte("a"), EvidenceMaxBytes+10))
	if !ev.Truncated || len(ev.Data) != EvidenceMaxBytes || ev.Label != EvidenceLabel || !ev.OverTLS {
		t.Errorf("unexpected evidence %+v", ev)
	}
	if NewEvidence("greeting", false, nil) != nil {
		t.Error("empty answer should give no evidence")
	}
}

func TestWriterEmitsOneLinePerRecord(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	for _, p := range []int{22, 80} {
		if err := w.Write(Record{Host: "127.0.0.1", IP: "127.0.0.1", Port: p, Protocol: ProtocolTCP, State: StateOpen, Service: ServiceUnknown}); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d", len(lines))
	}
	var r map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &r); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"host", "port", "protocol", "state", "service"} {
		if _, ok := r[k]; !ok {
			t.Errorf("field %q missing", k)
		}
	}
}
