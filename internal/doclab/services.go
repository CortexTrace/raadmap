package doclab

import (
	"bufio"
	_ "embed" // for the recorded exchange below
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file is how each stand-in answers one connection. A stand-in says
// what the service it stands in for says and nothing else: it keeps no
// state, checks no password and serves no file.

// clientWait is how long a stand-in waits for a client's next words before
// it gives the connection up.
const clientWait = 5 * time.Second

// recordedSSH is what an OpenSSH 9.6p1 server of Ubuntu 24.04 sent the
// collector on connection: its identification string and the key exchange
// initialisation that follows it, quoted as an observation quotes an answer.
// It is the recording internal/probe/sshmsg tests its parser on, and a test
// here holds the two copies equal.
//
//go:embed testdata/openssh-9.6p1-ubuntu-24.04.txt
var recordedSSH string

// answerSSH sends the recorded exchange and then listens until the client
// goes away, as a server does while it waits for the client's key exchange.
func answerSSH(conn net.Conn) {
	exchange, err := output.Unquote(strings.TrimRight(recordedSSH, "\n"))
	if err != nil {
		return
	}
	if _, err := conn.Write(exchange); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(clientWait))
	_, _ = io.Copy(io.Discard, conn)
}

// What the stand-in mail server says. The greeting and the reply to EHLO are
// those of the Postfix 3.9.11 observation (db/observations,
// postfix-alpine-3.20.yaml), with the host name changed to one in the
// reserved domain "test".
const (
	mailGreeting = "220 mail.lab.test ESMTP Postfix\r\n"
	mailHello    = "250-mail.lab.test\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n" +
		"250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING\r\n"
	mailBye     = "221 2.0.0 Bye\r\n"
	mailUnknown = "502 5.5.2 Error: command not recognized\r\n"
)

// answerMail greets, answers EHLO with what the server supports and QUIT
// with a goodbye, and refuses every other command.
func answerMail(conn net.Conn) {
	if _, err := io.WriteString(conn, mailGreeting); err != nil {
		return
	}
	lines := bufio.NewReader(io.LimitReader(conn, requestLimit))
	for {
		_ = conn.SetReadDeadline(time.Now().Add(clientWait))
		line, err := lines.ReadString('\n')
		if err != nil {
			return
		}
		switch command, _, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(line)), " "); command {
		case "EHLO":
			_, err = io.WriteString(conn, mailHello)
		case "QUIT":
			_, _ = io.WriteString(conn, mailBye)
			return
		default:
			_, err = io.WriteString(conn, mailUnknown)
		}
		if err != nil {
			return
		}
	}
}

// requestLimit is the most a stand-in reads from one client.
const requestLimit = 8 << 10

// reply is one HTTP answer of a stand-in web application.
type reply struct {
	// status is the status line without the protocol: "200 OK".
	status string
	// headers are written in this order, each as "Name: value".
	headers []string
	// body is the answer's body.
	body string
}

// application is a stand-in web application: it answers a request for a
// path with a reply.
type application func(method, path string) reply

// bytes renders the reply as it goes on the wire. Every reply closes the
// connection, so no stand-in keeps one open.
func (r reply) bytes() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %s\r\n", r.status)
	for _, header := range r.headers {
		b.WriteString(header + "\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(r.body), r.body)
	return []byte(b.String())
}

// badRequest is the answer to anything that is not an HTTP request, such as
// another protocol's probe.
var badRequest = reply{status: "400 Bad Request", headers: []string{"Content-Type: text/plain"}, body: "400 Bad Request\n"}

// answerWeb returns the answer function of a stand-in web application: it
// reads one request, answers it and ends the connection.
func answerWeb(app application) func(net.Conn) {
	return func(conn net.Conn) {
		_ = conn.SetReadDeadline(time.Now().Add(clientWait))
		method, path, ok := readRequest(conn)
		answer := badRequest
		if ok {
			answer = app(method, path)
		}
		_, _ = conn.Write(answer.bytes())
	}
}

// readRequest reads a request up to the blank line that ends its headers
// and returns its method and path. ok is false for anything that is not an
// HTTP request.
func readRequest(conn net.Conn) (method, path string, ok bool) {
	lines := bufio.NewReader(io.LimitReader(conn, requestLimit))
	first, err := lines.ReadString('\n')
	if err != nil {
		return "", "", false
	}
	words := strings.Fields(first)
	if len(words) != 3 || !strings.HasPrefix(words[2], "HTTP/1.") {
		return "", "", false
	}
	for {
		line, err := lines.ReadString('\n')
		if err != nil || strings.TrimRight(line, "\r\n") == "" {
			return words[0], words[1], true
		}
	}
}

// What the stand-in application behind a front server says. The
// application's answer is that of the Jenkins 2.479.3 observation
// (db/observations, jenkins-2.479.3.yaml): every address refuses with the
// page that asks for sign-in, and a header states the version. The Server
// header is the one nginx 1.27.5 sends (db/observations,
// nginx-1.27-alpine.yaml), as it is when nginx passes requests on to an
// application. The session cookie's value is invented.
var frontedHeaders = []string{
	"Server: nginx/1.27.5",
	"X-Content-Type-Options: nosniff",
	"Set-Cookie: JSESSIONID.408c3222=node0labexamplesession0000000000.node0; Path=/; HttpOnly",
	"Expires: Thu, 01 Jan 1970 00:00:00 GMT",
	"Content-Type: text/html;charset=utf-8",
	"X-Hudson: 1.395",
	"X-Jenkins: 2.479.3",
	"X-Jenkins-Session: b906316b",
}

// signInPage is the page the application refuses with; from names the
// address that was asked for, as the application's own page does.
const signInPage = "<html><head><meta http-equiv='refresh' content='1;url=/login?from=%s'/></head>" +
	"<body style='background-color:white; color:white;'>\nAuthentication required\n<!--\n-->\n\n</body></html>"

// frontedApplication answers as a Jenkins behind an nginx does to a client
// that has not signed in.
func frontedApplication(method, path string) reply {
	if method != "GET" {
		return reply{status: "405 Method Not Allowed", headers: append([]string{"Allow: GET"}, frontedHeaders...)}
	}
	return reply{status: "403 Forbidden", headers: frontedHeaders, body: fmt.Sprintf(signInPage, url.QueryEscape(path))}
}

// What the stand-in application nothing names says: a front page and, for
// every other path, a plain refusal. Neither names a product.
const (
	shopPage = "<!doctype html>\n<html>\n<head>\n<title>Lab shop</title>\n</head>\n<body>\n" +
		"<p>An item for sale in the lab shop.</p>\n<p>Another item for sale in the lab shop.</p>\n</body>\n</html>\n"
	shopMissing = "Not found.\n"
)

// unnamedApplication answers as a web application RaadMap's database has
// no entry for.
func unnamedApplication(method, path string) reply {
	switch {
	case method != "GET":
		return reply{status: "405 Method Not Allowed", headers: []string{"Allow: GET"}}
	case path == "/":
		return reply{status: "200 OK", headers: []string{"Content-Type: text/html"}, body: shopPage}
	}
	return reply{status: "404 Not Found", headers: []string{"Content-Type: text/plain"}, body: shopMissing}
}
