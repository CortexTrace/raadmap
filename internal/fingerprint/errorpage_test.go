package fingerprint

import "testing"

// errorPageFile is a database with one entry written for the error page
// any HTTP probe may draw, one for the answer to GET / only, and the
// generic entry.
const errorPageFile = `family: demo
fingerprints:
  - id: demo-error-page
    service: http
    probe: http-error-page
    match: '<address>demod/([0-9.]+)</address>'
    product: demod
    version: $1
    source: {kind: rfc, rfc: 9110}
  - id: demo-error-title
    service: http
    probe: http-error-page
    part: title
    match: '^Demo Framework Error$'
    product: Demo Framework
    source: {kind: rfc, rfc: 9110}
  - id: demo-root-only
    service: http
    probe: http-get
    match: '(?im)^Server: rootd\r?$'
    product: rootd
    source: {kind: rfc, rfc: 9110}
  - id: demo-generic
    service: http
    probe: http-get
    match: '^HTTP/1\.[01] \d{3}'
    product: HTTP server
    generic: true
    source: {kind: rfc, rfc: 9112}
`

func TestErrorPageEntryIsTriedOnEveryHTTPProbe(t *testing.T) {
	db, err := load(t, errorPageFile)
	if err != nil {
		t.Fatal(err)
	}
	page := "\r\n\r\n<h1>Not Found</h1><address>demod/2.4</address>"
	cases := []struct {
		name, probe, answer, wantID, wantVersion string
	}{
		{"404 to GET /", "http-get", "HTTP/1.1 404 Not Found" + page, "demo-error-page", "2.4"},
		{"404 to a follow-up", "http-get-version", "HTTP/1.1 404 Not Found" + page, "demo-error-page", "2.4"},
		{"405 to OPTIONS", "http-options", "HTTP/1.1 405 Method Not Allowed" + page, "demo-error-page", "2.4"},
		{"500", "http-get-api-health", "HTTP/1.0 500 Internal Server Error" + page, "demo-error-page", "2.4"},
		{"a part of an error page", "http-get-version", "HTTP/1.1 404 Not Found\r\n\r\n<title>Demo Framework Error</title>", "demo-error-title", ""},
		// The same text under a success status is the site's own content,
		// not the server's error page.
		{"200 is not an error page", "http-get", "HTTP/1.1 200 OK" + page, "demo-generic", ""},
		{"302 is not an error page", "http-get", "HTTP/1.1 302 Found" + page, "demo-generic", ""},
		{"an entry for GET / still wins on GET /", "http-get", "HTTP/1.1 200 OK\r\nServer: rootd\r\n\r\n", "demo-root-only", ""},
	}
	for _, c := range cases {
		r, ok := db.Match(c.probe, []byte(c.answer))
		if !ok || r.ID != c.wantID || r.Version != c.wantVersion {
			t.Errorf("%s: got %+v, %v; want %s %q", c.name, r, ok, c.wantID, c.wantVersion)
		}
	}
	// Nothing but an HTTP probe's answer is an error page, whatever it says.
	for _, c := range []struct{ probe, answer string }{
		{"greeting", "HTTP/1.1 404 Not Found" + page},
		{"redis-info", "HTTP/1.1 400 Bad Request" + page},
		{"http-get-version", "<address>demod/2.4</address>"},
		{"http-get-version", "HTTP/1.1 4"},
	} {
		if r, ok := db.Match(c.probe, []byte(c.answer)); ok {
			t.Errorf("%s answer %q matched %s", c.probe, c.answer, r.ID)
		}
	}
}

func TestErrorPageProbeNeedsNoCatalogueEntry(t *testing.T) {
	// probes does not list http-error-page: the schema accepts the
	// name on its own, because no request carries it.
	for _, id := range probes {
		if id == ProbeErrorPage {
			t.Fatalf("%s must not be a catalogue probe in this test", ProbeErrorPage)
		}
	}
	if _, err := load(t, errorPageFile); err != nil {
		t.Fatalf("entry for %s refused: %v", ProbeErrorPage, err)
	}
}
