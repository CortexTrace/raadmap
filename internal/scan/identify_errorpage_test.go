package scan

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

// cannedServer answers each HTTP request with the recorded answer for its
// "METHOD path", or with fallback for anything else, and closes. The
// answers are sent byte for byte, so header order and spelling are those
// of the server that was observed (a Go test server would reorder them).
// A first line that is not an HTTP request line gets no answer, as from a
// server that drops what it cannot read.
func cannedServer(t *testing.T, answers map[string]string, fallback string) int {
	t.Helper()
	return listen(t, func(c net.Conn) {
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || !strings.HasPrefix(fields[2], "HTTP/") {
			return
		}
		answer, ok := answers[fields[0]+" "+fields[1]]
		if !ok {
			answer = fallback
		}
		_, _ = c.Write([]byte(answer))
	})
}

// Answers recorded from Express with its X-Powered-By header switched off
// (db/observations/express-*-root.yaml and express-*-anonymous.yaml).
const (
	expressRoot = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 2\r\n" +
		"ETag: W/\"2-eoX0dku9ba8cNUXvu/DyeabcC+s\"\r\nConnection: close\r\n\r\nok"
	expressNotFound = "HTTP/1.1 404 Not Found\r\nContent-Security-Policy: default-src 'none'\r\n" +
		"X-Content-Type-Options: nosniff\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 146\r\nConnection: close\r\n\r\n" +
		"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n" +
		"<pre>Cannot GET /version</pre>\n</body>\n</html>\n"
	express5Options = "HTTP/1.1 200 OK\r\nAllow: GET, HEAD\r\nContent-Length: 9\r\nContent-Type: text/plain\r\n" +
		"X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\nGET, HEAD"
)

// TestErrorPageOfAFollowUpNamesTheServer covers a server that says
// nothing about itself at "/": the page it writes for a path it does not
// have, drawn by an HTTP follow-up, is what names it.
func TestErrorPageOfAFollowUpNamesTheServer(t *testing.T) {
	port := cannedServer(t, map[string]string{"GET /": expressRoot, "OPTIONS /": express5Options}, expressNotFound)
	res := identifyLocal(t, ProbeTarget("127.0.0.1", port, ""))
	rec := record(res)
	if rec.Service != "http" || rec.Product != "Express" || rec.Version != "" {
		t.Errorf("identification = %s %q %q, want http Express", rec.Service, rec.Product, rec.Version)
	}
	if res.Match == nil || res.Match.ID != "express-default-not-found" || res.Evidence == nil || res.Evidence.Probe == "http-get" {
		t.Errorf("match = %+v, evidence = %+v; want the not-found entry on a follow-up's answer", res.Match, res.Evidence)
	}
	if !strings.Contains(rec.Info, "Connect writes identically") {
		t.Errorf("info = %q, want the note that Connect writes the same page", rec.Info)
	}
	if rec.HTTP == nil || rec.HTTP.Status != 200 || strings.Join(rec.HTTP.Methods, ",") != "GET,HEAD" {
		t.Errorf("HTTP detail = %+v, want the root answer's status and the allowed methods", rec.HTTP)
	}
	// The match is specific, so the answers are not kept as for an
	// unidentified service.
	if len(rec.Answers) != 0 {
		t.Errorf("%d answers kept for an identified service", len(rec.Answers))
	}
}

// TestOptionsAnswerNamesExpress covers a server whose every GET is the
// application's own content: only Express's answer to OPTIONS names it.
func TestOptionsAnswerNamesExpress(t *testing.T) {
	port := cannedServer(t, map[string]string{"OPTIONS /": express5Options}, expressRoot)
	res := identifyLocal(t, ProbeTarget("127.0.0.1", port, ""))
	rec := record(res)
	if rec.Product != "Express" || res.Match == nil || res.Match.ID != "express-5-options" {
		t.Errorf("identification = %q by %+v, want Express by express-5-options", rec.Product, res.Match)
	}
	if rec.Info != "OPTIONS answered as Express 5 does" {
		t.Errorf("info = %q", rec.Info)
	}
}

// TestErrorPageTextUnderSuccessIsNotAnErrorPage makes sure the text of an
// error page served as ordinary content (a tutorial quoting it, say) does
// not name the server.
func TestErrorPageTextUnderSuccessIsNotAnErrorPage(t *testing.T) {
	quoted := strings.Replace(expressNotFound, "HTTP/1.1 404 Not Found", "HTTP/1.1 200 OK", 1)
	port := cannedServer(t, nil, quoted)
	res := identifyLocal(t, ProbeTarget("127.0.0.1", port, ""))
	if res.Match == nil || !res.Match.Generic {
		t.Errorf("match = %+v, want only the generic HTTP entry", res.Match)
	}
}
