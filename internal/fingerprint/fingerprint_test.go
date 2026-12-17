package fingerprint

import (
	"strings"
	"testing"
	"testing/fstest"
)

var probes = []string{"greeting", "http-get"}

const goodFile = `family: demo
observed:
  - image: demo:1@sha256:0000
    version: "1.0"
    date: "2026-12-14"
fingerprints:
  - id: demo-ssh
    service: ssh
    probe: greeting
    match: '^SSH-2\.0-Demo_(?P<ver>[\d.]+)(?: (\w+))?\r?\n'
    product: Demo SSH
    version: ${ver}
    os: $2
    source: {kind: observed, image: demo:1@sha256:0000}
  - id: demo-http-generic
    service: http
    probe: http-get
    match: '^HTTP/1\.[01] \d{3}'
    product: HTTP server
    generic: true
    source: {kind: rfc, rfc: 9112}
  - id: demo-http
    service: http
    probe: http-get
    match: '(?m)^Server: Demo/([\d.]+)'
    product: Demo httpd
    version: $1
    source: {kind: vendor-docs, url: "https://example.org/demo"}
`

func load(t *testing.T, body string) (*DB, error) {
	t.Helper()
	return Load(fstest.MapFS{"demo.yaml": {Data: []byte(body)}}, probes)
}

func TestMatcher(t *testing.T) {
	db, err := load(t, goodFile)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := db.Match("greeting", []byte("SSH-2.0-Demo_9.1 Debian\r\n"))
	if !ok || r.ID != "demo-ssh" || r.Version != "9.1" || r.OS != "Debian" || r.Product != "Demo SSH" {
		t.Errorf("ssh match = %+v, %v", r, ok)
	}
	r, ok = db.Match("http-get", []byte("HTTP/1.1 200 OK\r\nServer: Demo/2.4\r\n\r\n"))
	if !ok || r.ID != "demo-http" || r.Version != "2.4" || r.Generic {
		t.Errorf("specific entry should win over generic: %+v", r)
	}
	r, ok = db.Match("http-get", []byte("HTTP/1.0 404 Not Found\r\n\r\n"))
	if !ok || r.ID != "demo-http-generic" || !r.Generic {
		t.Errorf("generic fallback = %+v, %v", r, ok)
	}
	if _, ok := db.Match("greeting", []byte("220 mail ready\r\n")); ok {
		t.Error("unexpected match")
	}
	if _, ok := db.Match("greeting", nil); ok {
		t.Error("empty answer must not match")
	}
}

func TestCleanBoundsHostileValues(t *testing.T) {
	db, err := load(t, goodFile)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("9", maxFieldRunes*2)
	r, ok := db.Match("http-get", []byte("HTTP/1.1 200 OK\r\nServer: Demo/"+long+"\r\n"))
	if !ok || len(r.Version) != maxFieldRunes {
		t.Errorf("version not bounded: %d runes", len(r.Version))
	}
}

// TestAProductKeepsWhatTheServiceSent fills a product and a version from a
// Server header that holds an escape character and the four characters a
// service types to look like one. Both are kept as the service sent them,
// so that each output format can write the first as \x1b and the second
// as \\x1b; a product with the escape character silently taken out would
// show a name the service never sent.
func TestAProductKeepsWhatTheServiceSent(t *testing.T) {
	const quoting = `family: demo
observed:
  - image: demo:1@sha256:0000
    version: "1.0"
    date: "2026-12-14"
fingerprints:
  - id: demo-server-header
    service: http
    probe: http-get
    match: '(?m)^Server: ([^/\r\n]+)/([^\r\n]+)\r\n'
    product: $1
    version: $2
    generic: true
    source: {kind: rfc, rfc: 9110}
`
	db, err := load(t, quoting)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := db.Match("http-get", []byte("HTTP/1.1 200 OK\r\nServer: Ap\x1b[5mache/2.4 \\x1b[5m\r\n\r\n"))
	if !ok || r.Product != "Ap\x1b[5mache" || r.Version != `2.4 \x1b[5m` {
		t.Errorf("product %q, version %q (%v); want both as the service sent them", r.Product, r.Version, ok)
	}
}

func TestSchemaRejects(t *testing.T) {
	entry := func(src, match, version string) string {
		return `family: demo
fingerprints:
  - id: x
    service: s
    probe: greeting
    match: '` + match + `'
    product: P
    version: '` + version + `'
    source: ` + src + "\n"
	}
	bad := map[string]string{
		"no source":           entry("{}", "a", ""),
		"unknown kind":        entry("{kind: guessed}", "a", ""),
		"observed no digest":  entry("{kind: observed, image: demo:1}", "a", ""),
		"rfc no number":       entry("{kind: rfc}", "a", ""),
		"vendor http url":     entry("{kind: vendor-docs, url: 'http://example.org'}", "a", ""),
		"third-party noentry": entry("{kind: third-party}", "a", ""),
		"bad regex":           entry("{kind: rfc, rfc: 1}", "(unclosed", ""),
		"missing group":       entry("{kind: rfc, rfc: 1}", "a(b)", "$2"),
		"missing named group": entry("{kind: rfc, rfc: 1}", "a(b)", "${ver}"),
		"unknown field":       entry("{kind: rfc, rfc: 1}\n    colour: red", "a", ""),
		"wrong family":        strings.Replace(entry("{kind: rfc, rfc: 1}", "a", ""), "family: demo", "family: other", 1),
		"unknown probe":       strings.Replace(entry("{kind: rfc, rfc: 1}", "a", ""), "probe: greeting", "probe: nosuch", 1),
	}
	for name, body := range bad {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
	if _, err := load(t, entry("{kind: rfc, rfc: 1}", "a(b)", "$1")); err != nil {
		t.Errorf("valid entry refused: %v", err)
	}
}

func TestDuplicateIDs(t *testing.T) {
	_, err := Load(fstest.MapFS{
		"demo.yaml":  {Data: []byte(goodFile)},
		"other.yaml": {Data: []byte(strings.Replace(goodFile, "family: demo", "family: other", 1))},
	}, probes)
	if err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("duplicate ids not refused: %v", err)
	}
}

// TestLoadSkipsTheTablesThatAreNotFamilies checks that the two tables kept
// in the database folder beside the families are left to their own readers:
// neither is read as a family, whatever it holds, and a folder that holds
// nothing else is still empty.
func TestLoadSkipsTheTablesThatAreNotFamilies(t *testing.T) {
	notAFamily := &fstest.MapFile{Data: []byte("products: [not a fingerprint family]\n")}
	db, err := Load(fstest.MapFS{
		"demo.yaml":           {Data: []byte(goodFile)},
		ProductIdentifierFile: notAFamily,
		ComponentsFile:        notAFamily,
	}, probes)
	if err != nil || len(db.Files) != 1 {
		t.Errorf("Load = %v, %v; want the one family and no error", db, err)
	}
	_, err = Load(fstest.MapFS{ProductIdentifierFile: notAFamily, ComponentsFile: notAFamily}, probes)
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("a folder with the two tables and no family: error = %v, want it called empty", err)
	}
}

// TestMatchIsBytewise checks that \xNN above 0x7f matches that byte and
// that "." consumes exactly one byte, even where bytes form valid UTF-8,
// while captured UTF-8 text comes back as sent.
func TestMatchIsBytewise(t *testing.T) {
	const body = `family: demo
fingerprints:
  - id: demo-binary
    service: demo
    probe: greeting
    match: '(?s)^\xdd\x07.{2}X:([^\x00]+)\x00'
    product: Demo
    version: $1
    source: {kind: rfc, rfc: 1}
`
	db, err := load(t, body)
	if err != nil {
		t.Fatal(err)
	}
	// 0xc3 0x9d is valid UTF-8 for one character; the pattern counts it as two bytes.
	data := append([]byte{0xdd, 0x07, 0xc3, 0x9d}, "X:1.0-café\x00"...)
	r, ok := db.Match("greeting", data)
	if !ok || r.Version != "1.0-café" {
		t.Errorf("binary match = %+v, %v", r, ok)
	}
	if _, ok := db.Match("greeting", []byte("Ý\x07abX:1\x00")); ok {
		t.Error(`\xdd must match the byte 0xdd, not the UTF-8 encoding of U+00DD`)
	}
}
