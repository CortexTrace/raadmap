package httpmsg

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// juiceShopAnswer is the start of what the lab's OWASP Juice Shop sent to
// GET / on 2026-12-15, as RaadMap's own scan recorded it.
const juiceShopAnswer = "HTTP/1.1 200 OK\r\n" +
	"Access-Control-Allow-Origin: *\r\n" +
	"X-Content-Type-Options: nosniff\r\n" +
	"X-Frame-Options: SAMEORIGIN\r\n" +
	"Feature-Policy: payment 'self'\r\n" +
	"X-Recruiting: /#/jobs\r\n" +
	"Accept-Ranges: bytes\r\n" +
	"Cache-Control: public, max-age=0\r\n" +
	"Content-Type: text/html; charset=UTF-8\r\n" +
	"Content-Length: 9984\r\n" +
	"Connection: close\r\n\r\n" +
	"<!--\n  ~ Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.\n" +
	"  ~ SPDX-License-Identifier: MIT\n  -->\n\n<!doctype html>\n<html lang=\"en\" data-beasties-container>\n<head>\n" +
	"  <meta charset=\"utf-8\">\n  <title>OWASP Juice Shop</title>\n" +
	"  <meta name=\"description\" content=\"Probably the most modern and sophisticated insecure web application\">\n"

func TestParseRecordedAnswer(t *testing.T) {
	a, ok := Parse([]byte(juiceShopAnswer))
	if !ok {
		t.Fatal("recorded answer did not parse")
	}
	if a.Status != 200 || a.Minor != 1 {
		t.Errorf("status %d, minor %d", a.Status, a.Minor)
	}
	if got := a.Header("content-type"); got != "text/html; charset=UTF-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := a.Header("x-frame-options"); got != "SAMEORIGIN" {
		t.Errorf("X-Frame-Options = %q", got)
	}
	if got := a.Title(); got != "OWASP Juice Shop" {
		t.Errorf("title = %q", got)
	}
	if got := a.Generator(); got != "" {
		t.Errorf("generator = %q, want none", got)
	}
	if a.IsRedirect() {
		t.Error("200 is not a redirect")
	}
}

func TestParseRefusesWhatIsNotHTTP(t *testing.T) {
	for _, in := range []string{
		"", "SSH-2.0-OpenSSH_9.6\r\n", "HTTP/2 200\r\n\r\n", "HTTP/1.1 20\r\n", "HTTP/1.1 2000 OK\r\n",
		"HTTP/1.x 200 OK\r\n", "HTTP/1.1  200 OK\r\n", "HTTP/1.1 abc OK\r\n", "HTTP/1.1 099 Low\r\n", "\x16\x03\x01\x00",
	} {
		if _, ok := Parse([]byte(in)); ok {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
	for _, in := range []string{"HTTP/1.0 404 Not Found", "HTTP/1.1 204\r\n\r\n", "HTTP/1.1 200 OK\nServer: x\n\nbody"} {
		if _, ok := Parse([]byte(in)); !ok {
			t.Errorf("Parse(%q) refused", in)
		}
	}
}

func TestHeaderFieldsAreBoundedAndTolerant(t *testing.T) {
	var b strings.Builder
	b.WriteString("HTTP/1.1 200 OK\r\n")
	b.WriteString("no colon here\r\n")
	b.WriteString("Bad Name: x\r\n")
	b.WriteString("X-Folded: first\r\n  second\r\n")
	b.WriteString("Set-Cookie: a=1\r\nset-cookie: b=2\r\n")
	for i := range maxFields * 2 {
		b.WriteString("X-Many-" + strings.Repeat("a", i%5) + ": v\r\n")
	}
	b.WriteString("\r\n")
	a, ok := Parse([]byte(b.String()))
	if !ok {
		t.Fatal("did not parse")
	}
	if len(a.Fields) != maxFields {
		t.Errorf("kept %d fields, want the limit %d", len(a.Fields), maxFields)
	}
	if got := a.Header("X-Folded"); got != "first second" {
		t.Errorf("folded value = %q", got)
	}
	if got := a.HeaderValues("Set-Cookie"); !reflect.DeepEqual(got, []string{"a=1", "b=2"}) {
		t.Errorf("repeated field = %q", got)
	}
	if a.Header("Bad Name") != "" || a.Header("missing") != "" {
		t.Error("a malformed or missing field returned a value")
	}
}

func TestChunkedBodyIsReassembled(t *testing.T) {
	whole := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"b\r\n<html><titl\r\n" + "10;ext=1\r\ne>Chunked</title\r\n" + "1\r\n>\r\n" + "0\r\n\r\n"
	a, _ := Parse([]byte(whole))
	if got := string(a.Body); got != "<html><title>Chunked</title>" {
		t.Errorf("body = %q", got)
	}
	if got := a.Title(); got != "Chunked" {
		t.Errorf("title = %q", got)
	}
	for _, cut := range []string{
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nnot hex",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nhuge claim",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7fffffff\r\n<title>Cut</title>",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc",
	} {
		a, ok := Parse([]byte(cut))
		if !ok {
			t.Errorf("%q did not parse", cut)
		}
		_ = a.Title()
	}
	a, _ = Parse([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7fffffff\r\n<title>Cut</title>"))
	if got := a.Title(); got != "Cut" {
		t.Errorf("title of a cut chunk = %q", got)
	}
}

func TestTitle(t *testing.T) {
	cases := map[string]string{
		"<title>Plain</title>":                                    "Plain",
		"<TITLE lang=en>\n  Upper &amp; lower \r\n</TiTlE>":       "Upper & lower",
		"<!-- <title>In a comment</title> --><title>Real</title>": "Real",
		"<title>Never closed":                                     "Never closed",
		"<titles>Not a title</titles><title>Second</title>":       "Second",
		"<title></title>":                                         "",
		"<p>no title</p>":                                         "",
		"<title":                                                  "",
		"<!-- unterminated <title>Hidden</title>":                 "",
		"<title>caf\xe9 latin-1</title>":                          "caf\u00e9 latin-1",
		"<title>caf\xc3\xa9 utf-8</title>":                        "caf\u00e9 utf-8",
		"<title>\x1b[2J\x1b[31mEscape\x07</title>":                "\x1b[2J\x1b[31mEscape\x07",
		"<title>&#27;[31mEntity&#x1b;[0m &#7;</title>":            "\x1b[31mEntity\x1b[0m \x07",
		`<title>typed \x1b[31m</title>`:                           `typed \x1b[31m`,
		"<title>a<b>c</title>":                                    "a<b>c",
	}
	for body, want := range cases {
		a, _ := Parse([]byte("HTTP/1.1 200 OK\r\n\r\n" + body))
		if got := a.Title(); got != want {
			t.Errorf("Title(%q) = %q, want %q", body, got, want)
		}
	}
	long, _ := Parse([]byte("HTTP/1.1 200 OK\r\n\r\n<title>" + strings.Repeat("long ", 5000) + "</title>"))
	if got := long.Title(); utf8.RuneCountInString(got) > MaxTitleRunes || !strings.HasSuffix(got, "...") {
		t.Errorf("long title not bounded: %d runes", utf8.RuneCountInString(got))
	}
}

func TestGenerator(t *testing.T) {
	cases := map[string]string{
		`<meta name="generator" content="WordPress 6.7.1">`:                                                    "WordPress 6.7.1",
		`<META CONTENT='Drupal 11 (https://www.drupal.org)' NAME='Generator' />`:                               "Drupal 11 (https://www.drupal.org)",
		`<meta name=generator content=Hugo>`:                                                                   "Hugo",
		`<meta charset="utf-8"><meta name="viewport" content="x"><meta name="generator" content="Ghost 6.84">`: "Ghost 6.84",
		`<meta name="generator" content="a > b">`:                                                              "a > b",
		`<meta name="description" content="generator">`:                                                        "",
		`<metadata name="generator" content="no">`:                                                             "",
		`<!-- <meta name="generator" content="Commented"> -->`:                                                 "",
		`<meta name="generator" content="unterminated`:                                                         "unterminated",
		`<meta name="generator">`:                                                                              "",
		`<meta = name="generator" content="stray equals">`:                                                     "stray equals",
		`<meta name="generator" content="&#27;[31mEsc&amp;ape">`:                                               "\x1b[31mEsc&ape",
		`<meta name="generator" content="first" content="second">`:                                             "first",
		`<meta`: "",
	}
	for body, want := range cases {
		a, _ := Parse([]byte("HTTP/1.1 200 OK\r\n\r\n" + body))
		if got := a.Generator(); got != want {
			t.Errorf("Generator(%q) = %q, want %q", body, got, want)
		}
	}
	many, _ := Parse([]byte("HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("<meta name=x content=y>", maxMetaTags+1) +
		`<meta name="generator" content="Too far">`))
	if got := many.Generator(); got != "" {
		t.Errorf("generator found past the scan limit: %q", got)
	}
	long, _ := Parse([]byte(`HTTP/1.1 200 OK` + "\r\n\r\n" + `<meta name="generator" content="` + strings.Repeat("g", 5000) + `">`))
	if got := long.Generator(); utf8.RuneCountInString(got) > MaxGeneratorRunes {
		t.Errorf("long generator not bounded: %d runes", utf8.RuneCountInString(got))
	}
}

func TestMethods(t *testing.T) {
	cases := []struct {
		headers string
		want    []string
	}{
		{"Allow: GET, HEAD, OPTIONS\r\n", []string{"GET", "HEAD", "OPTIONS"}},
		{"Allow: GET,HEAD\r\nAllow: POST, GET\r\n", []string{"GET", "HEAD", "POST"}},
		{"Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE\r\n", []string{"GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"}},
		{"Allow: GET\r\nAccess-Control-Allow-Methods: DELETE\r\n", []string{"GET"}},
		{"Allow: GET, bad method, <script>, \x1b[31m, " + strings.Repeat("X", 40) + ", POST\r\n", []string{"GET", "POST"}},
		{"Allow: \r\n", nil},
		{"Server: x\r\n", nil},
	}
	for _, c := range cases {
		a, _ := Parse([]byte("HTTP/1.1 204 No Content\r\n" + c.headers + "\r\n"))
		if got := a.Methods(); !reflect.DeepEqual(got, c.want) {
			t.Errorf("Methods(%q) = %q, want %q", c.headers, got, c.want)
		}
	}
	var many []string
	for i := range MaxMethods * 2 {
		many = append(many, "M"+strings.Repeat("A", i%20)+string(rune('A'+i%26)))
	}
	a, _ := Parse([]byte("HTTP/1.1 200 OK\r\nAllow: " + strings.Join(many, ",") + "\r\n\r\n"))
	if got := a.Methods(); len(got) > MaxMethods {
		t.Errorf("%d methods reported, limit %d", len(got), MaxMethods)
	}
}

func TestCookieSummaryNeverQuotesValues(t *testing.T) {
	a, _ := Parse([]byte("HTTP/1.1 200 OK\r\n" +
		"Set-Cookie: sid=SECRETVALUE; Path=/; HttpOnly; Secure; SameSite=Lax\r\n" +
		"Set-Cookie: lang=en\r\n" +
		"Set-Cookie: =novalue\r\n" +
		"Set-Cookie: bad name=x\r\n" +
		"Set-Cookie: esc=1; SameSite=\x1b[31m\r\n\r\n"))
	got := a.CookieSummary()
	if got != "sid (HttpOnly; Secure; SameSite=Lax), lang, esc" {
		t.Errorf("summary = %q", got)
	}
	if strings.Contains(got, "SECRETVALUE") {
		t.Error("a cookie value was reported")
	}
	var b strings.Builder
	b.WriteString("HTTP/1.1 200 OK\r\n")
	for i := range maxCookies * 3 {
		b.WriteString("Set-Cookie: c" + string(rune('a'+i)) + "=1\r\n")
	}
	many, _ := Parse([]byte(b.String() + "\r\n"))
	if n := strings.Count(many.CookieSummary(), ",") + 1; n != maxCookies {
		t.Errorf("%d cookies summarised, limit %d", n, maxCookies)
	}
}

func TestRedirect(t *testing.T) {
	for status, want := range map[string]bool{"301": true, "302": true, "303": true, "307": true, "308": true, "300": false, "304": false, "200": false} {
		a, _ := Parse([]byte("HTTP/1.1 " + status + " X\r\nLocation: /login\r\n\r\n"))
		if a.IsRedirect() != want {
			t.Errorf("IsRedirect for %s = %v", status, !want)
		}
	}
}
