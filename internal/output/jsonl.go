package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// This file writes the JSON lines: one object per port, then one per host,
// then one per caveat of the run.

// hostRecordKind is the value of the "record" key on a host's line, which
// tells it apart from a port's line (a port's line has no such key).
const hostRecordKind = "host"

// hostLine is a host as its JSON line carries it: the "record" key first,
// then the Host fields beside it.
type hostLine struct {
	// Record is always hostRecordKind.
	Record string `json:"record"`
	Host
}

// caveatRecordKind is the value of the "record" key on a caveat's line.
const caveatRecordKind = "caveat"

// caveatLine is a caveat as its JSON line carries it: the "record" key
// first, then the Caveat fields beside it.
type caveatLine struct {
	// Record is always caveatRecordKind.
	Record string `json:"record"`
	Caveat
}

// WriteCaveat emits one caveat's line: the Caveat fields with
// "record":"caveat" added. A scan that streamed its ports with Write calls
// this for each caveat when it ends, after the hosts.
func (w *Writer) WriteCaveat(c Caveat) error {
	return w.writeLine(caveatLine{Record: caveatRecordKind, Caveat: c})
}

// WriteHost emits one host's line: the Host fields with "record":"host"
// added. A scan that streamed its ports with Write calls this for each host
// when it ends.
func (w *Writer) WriteHost(h Host) error {
	return w.writeLine(hostLine{Record: hostRecordKind, Host: h})
}

// writeLine encodes one value as a line of JSON and writes it whole, so lines
// from several goroutines never interleave.
func (w *Writer) writeLine(v any) error {
	line, err := encodeLine(v)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.w.Write(line)
	return err
}

// encodeLine returns v as one line of JSON ending in a line feed, safe to
// show on a terminal (see encodeJSON).
func encodeLine(v any) ([]byte, error) {
	return encodeJSON(v, "")
}

// documentIndent is what each level of a JSON document is indented by.
const documentIndent = "  "

// WriteJSONDocument writes v to w as one indented JSON document ending in a
// line feed. It is the JSON form of a command's answer (-json), which a
// person may read on a terminal: the document is made safe for one exactly
// as a JSON line of a scan is, by the same function (encodeJSON), and
// leaves in a single write.
func WriteJSONDocument(w io.Writer, v any) error {
	document, err := encodeJSON(v, documentIndent)
	if err != nil {
		return err
	}
	_, err = w.Write(document)
	return err
}

// encodeJSON returns v as JSON ending in a line feed: on one line when
// indent is empty, otherwise on several, each level indented by indent. It
// is the one place RaadMap's JSON is encoded for a stream, so every JSON
// form keeps the same promise. The encoder already writes the ASCII control
// characters as escapes; escapeUnprintable does the same for every other
// character that does not print, so the text is safe to show on a terminal.
// The value a reader parses is unchanged.
func encodeJSON(v any, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return escapeUnprintable(buf.Bytes()), nil
}

// escapeUnprintable rewrites, in encoded JSON, each character above ASCII
// that does not print (and the delete character) as a \uXXXX escape. Such
// characters can only stand inside a JSON string, where the escape means the
// same character, so the text still decodes to the same value. A byte
// that is not valid UTF-8, which the encoder never writes, would become the
// replacement character's escape.
func escapeUnprintable(line []byte) []byte {
	if !needsEscaping(line) {
		return line
	}
	out := make([]byte, 0, len(line))
	for i := 0; i < len(line); {
		r, size := utf8.DecodeRune(line[i:])
		invalid := r == utf8.RuneError && size <= 1
		if !invalid && (r < lastASCII || unicode.IsPrint(r)) {
			out = append(out, line[i:i+size]...)
		} else {
			out = appendUnicodeEscape(out, r)
		}
		i += size
	}
	return out
}

// needsEscaping reports whether a line holds any byte escapeUnprintable might
// have to rewrite: the delete character or anything above ASCII.
func needsEscaping(line []byte) bool {
	for _, c := range line {
		if c >= lastASCII {
			return true
		}
	}
	return false
}

// appendUnicodeEscape appends the JSON escape of r: \uXXXX, or a surrogate
// pair of two such escapes for a character beyond the basic plane.
func appendUnicodeEscape(out []byte, r rune) []byte {
	if high, low := utf16.EncodeRune(r); high != unicode.ReplacementChar {
		return fmt.Appendf(out, `\u%04x\u%04x`, high, low)
	}
	return fmt.Appendf(out, `\u%04x`, r)
}

// writeJSONLines writes every port record as its own line, in the order the
// report holds them, then one line per host of Stats.HostDetails, then one
// line per caveat. A run with no caveat, which is the ordinary case, ends
// with its last host.
func writeJSONLines(w io.Writer, r Report) error {
	lines := NewWriter(w)
	for _, record := range r.Records {
		if err := lines.Write(record); err != nil {
			return err
		}
	}
	for _, host := range r.Stats.HostDetails {
		if err := lines.WriteHost(host); err != nil {
			return err
		}
	}
	for _, caveat := range r.Caveats {
		if err := lines.WriteCaveat(caveat); err != nil {
			return err
		}
	}
	return nil
}
