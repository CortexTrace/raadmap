package fingerprint

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// partsFile is a database that names a server from its header and
// applications from the page title, the generator element and a named
// header, with details on one entry.
const partsFile = `family: demo
fingerprints:
  - id: demo-server
    service: http
    probe: http-get
    match: '(?im)^Server: frontd(?:/([0-9.]+))?\r?$'
    product: frontd
    version: $1
    source: {kind: rfc, rfc: 9110}
  - id: demo-title
    service: http
    probe: http-get
    part: title
    layer: application
    match: '^Demo Shop$'
    product: Demo Shop
    source: {kind: rfc, rfc: 9110}
  - id: demo-generator
    service: http
    probe: http-get
    part: generator
    layer: application
    match: '^DemoCMS ([0-9][0-9.]*)$'
    product: DemoCMS
    version: $1
    source: {kind: rfc, rfc: 9110}
  - id: demo-header
    service: http
    probe: http-get
    part: header:X-Demo-Version
    layer: application
    match: '^([0-9][0-9.]*)$'
    product: Demo Panel
    version: $1
    details:
      - match: '(?im)^X-Demo-Mode: (\w+)\r?$'
        text: mode $1
      - match: '(?im)^X-Demo-Auth: required\r?$'
        text: sign-in required
      - match: 'never there'
        text: absent
      - match: '(?im)^X-Demo-Tls: on\r?$'
        text: TLS offered
        otherwise: TLS not offered
    source: {kind: rfc, rfc: 9110}
  - id: demo-generic
    service: http
    probe: http-get
    match: '^HTTP/1\.[01] \d{3}'
    product: HTTP server
    generic: true
    source: {kind: rfc, rfc: 9112}
`

func loadParts(t *testing.T) *DB {
	t.Helper()
	db, err := load(t, partsFile)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestMatchOnTitleGeneratorAndHeader(t *testing.T) {
	db := loadParts(t)
	cases := []struct {
		name, answer, id, product, version string
	}{
		{"title", "HTTP/1.1 200 OK\r\n\r\n<html><title> Demo\n Shop </title>", "demo-title", "Demo Shop", ""},
		{"generator", "HTTP/1.1 200 OK\r\n\r\n<meta name='generator' content='DemoCMS 4.2'>", "demo-generator", "DemoCMS", "4.2"},
		{"header", "HTTP/1.1 403 Forbidden\r\nx-demo-version: 2.5.1\r\n\r\n", "demo-header", "Demo Panel", "2.5.1"},
		{"second header value", "HTTP/1.1 200 OK\r\nX-Demo-Version: beta\r\nX-Demo-Version: 3.0\r\n\r\n", "demo-header", "Demo Panel", "3.0"},
		{"title text elsewhere is not the title", "HTTP/1.1 200 OK\r\nX-Note: Demo Shop\r\n\r\n<p>Demo Shop</p>", "demo-generic", "HTTP server", ""},
		{"title in a comment", "HTTP/1.1 200 OK\r\n\r\n<!-- <title>Demo Shop</title> -->", "demo-generic", "HTTP server", ""},
	}
	for _, c := range cases {
		r, ok := db.Match("http-get", []byte(c.answer))
		if !ok || r.ID != c.id || r.Product != c.product || r.Version != c.version {
			t.Errorf("%s: got %+v, %v; want %s %q %q", c.name, r, ok, c.id, c.product, c.version)
		}
	}
	if _, ok := db.Match("http-get", []byte("<title>Demo Shop</title>")); ok {
		t.Error("a part must not match an answer that is not HTTP")
	}
}

func TestApplicationIsTriedBeforeServer(t *testing.T) {
	db := loadParts(t)
	answer := []byte("HTTP/1.1 200 OK\r\nServer: frontd/1.2\r\n\r\n<title>Demo Shop</title>")
	first, ok := db.Match("http-get", answer)
	if !ok || first.ID != "demo-title" || !first.Application {
		t.Fatalf("first match = %+v, want the application", first)
	}
	all := db.MatchAll("http-get", answer)
	var ids []string
	for _, r := range all {
		ids = append(ids, r.ID)
	}
	if got := strings.Join(ids, ","); got != "demo-title,demo-server,demo-generic" {
		t.Errorf("MatchAll order = %s", got)
	}
	if all[1].Application || all[1].Version != "1.2" || !all[2].Generic {
		t.Errorf("server or generic result wrong: %+v", all)
	}
	if got := db.MatchAll("http-get", nil); got != nil {
		t.Errorf("empty answer matched: %+v", got)
	}
}

func TestDetailsAreJoinedAndBounded(t *testing.T) {
	db := loadParts(t)
	r, _ := db.Match("http-get", []byte("HTTP/1.1 200 OK\r\nX-Demo-Version: 1.0\r\nX-Demo-Auth: required\r\nX-Demo-Mode: cluster\r\n\r\n"))
	if r.Info != "mode cluster; sign-in required; TLS not offered" {
		t.Errorf("info = %q", r.Info)
	}
	// A detail with an otherwise text always reports one of the two.
	r, _ = db.Match("http-get", []byte("HTTP/1.1 200 OK\r\nX-Demo-Version: 1.0\r\nX-Demo-Tls: on\r\n\r\n"))
	if r.Info != "TLS offered" {
		t.Errorf("info with the pattern found = %q", r.Info)
	}
	r, _ = db.Match("http-get", []byte("HTTP/1.1 200 OK\r\nX-Demo-Version: 1.0\r\n\r\n"))
	if r.Info != "TLS not offered" {
		t.Errorf("info with no pattern found = %q", r.Info)
	}
	hostile := "HTTP/1.1 200 OK\r\nX-Demo-Version: 1.0\r\nX-Demo-Mode: " + strings.Repeat("m", 5000) + "\r\n\r\n"
	r, _ = db.Match("http-get", []byte(hostile))
	if n := utf8.RuneCountInString(r.Info); n > maxInfoRunes {
		t.Errorf("info is %d runes, limit %d", n, maxInfoRunes)
	}
}

func TestProbesNaming(t *testing.T) {
	db := loadParts(t)
	got := db.ProbesNaming("demo shop")
	if len(got) != 1 || !got["http-get"] {
		t.Errorf("ProbesNaming = %v", got)
	}
	if got := db.ProbesNaming("Nothing"); len(got) != 0 {
		t.Errorf("unknown product named by %v", got)
	}
}

func TestSchemaRejectsBadPartsLayersAndDetails(t *testing.T) {
	entry := func(probe, extra string) string {
		return `family: demo
fingerprints:
  - id: x
    service: http
    probe: ` + probe + `
    match: 'a(b)'
    product: P
` + extra + `    source: {kind: rfc, rfc: 1}
`
	}
	bad := map[string]string{
		"unknown part":             entry("http-get", "    part: body\n"),
		"part on a non-HTTP probe": entry("greeting", "    part: title\n"),
		"header part with no name": entry("http-get", "    part: 'header:'\n"),
		"header part with a space": entry("http-get", "    part: 'header:X Bad'\n"),
		"unknown layer":            entry("http-get", "    layer: server\n"),
		"generic application":      entry("http-get", "    layer: application\n    generic: true\n"),
		"detail without text":      entry("http-get", "    details:\n      - match: 'x'\n"),
		"detail without match":     entry("http-get", "    details:\n      - text: 'x'\n"),
		"detail bad regex":         entry("http-get", "    details:\n      - match: '(x'\n        text: y\n"),
		"detail missing group":     entry("http-get", "    details:\n      - match: 'x'\n        text: $1\n"),
		"detail unknown field":     entry("http-get", "    details:\n      - match: 'x'\n        text: y\n        colour: red\n"),
		"otherwise with a group":   entry("http-get", "    details:\n      - match: '(x)'\n        text: y\n        otherwise: not $1\n"),
		"otherwise too long":       entry("http-get", "    details:\n      - match: 'x'\n        text: y\n        otherwise: "+strings.Repeat("o", maxFieldRunes+1)+"\n"),
		"too many details":         entry("http-get", "    details:\n"+strings.Repeat("      - match: 'x'\n        text: y\n", maxDetails+1)),
	}
	for name, body := range bad {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
	good := []string{
		entry("http-get", "    part: title\n    layer: application\n"),
		entry("http-get", "    part: 'header:X-Powered-By'\n"),
		entry("greeting", "    details:\n      - match: 'v(\\d)'\n        text: protocol $1\n"),
		entry("greeting", "    details:\n      - match: 'auth'\n        text: sign-in required\n        otherwise: no sign-in required\n"),
	}
	for _, body := range good {
		if _, err := load(t, body); err != nil {
			t.Errorf("valid entry refused: %v\n%s", err, body)
		}
	}
}
