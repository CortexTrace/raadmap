package main

import (
	"bufio"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cortextrace/raadmap/internal/colour"
	"github.com/cortextrace/raadmap/internal/output"
)

// The test in this file holds every output format to the promise of
// docs/OUTPUT.md section 1 for the fields RaadMap reads out of an answer:
// the field keeps the characters the service sent, and each format makes
// them safe in its own way. A reader can then tell an escape character the
// service sent, which a report writes \x1b, from the four characters \x1b
// the service typed to look like one, which a report writes \\x1b, and a
// reader of the JSON lines gets back the text the service sent.

// Each value below holds an escape character the service sent, then a C1
// control character (U+009B, which a terminal may also take to start a
// sequence), and after them the characters a service types to look like
// each: \x1b and \u{9b}. The C1 character is there because a report writes
// it \u{9b} in a field and \xc2\x9b where it quotes the raw answer, so the
// test can tell the field from the quote around it. None holds white
// space, a slash, a comma or a colon, so that no format wraps the value or
// writes it any other way than output.Sanitise does.
const (
	// sentSoftware and sentComment are the two fields of an SSH
	// identification line.
	sentSoftware = "Real\x1b[5m\u009bSSH\\x1b[5m\\u{9b}"
	sentComment  = "Note\x1b[31m\u009b\\x1b[31m\\u{9b}"
	// sentServer is a web server's Server header. The generic entry of
	// the database for a Server header quotes it as the product.
	sentServer = "Ap\x1b[5m\u009bache\\x1b[5m\\u{9b}"
	// sentTitle and sentGenerator are a page's title and generator.
	sentTitle     = "T\x1b]0;x\x07\u009b\\x1b]0;x\\u{9b}"
	sentGenerator = "Gen\x1b[31m\u009b\\x1b[31m\\u{9b}"
)

// rawWebServer starts a loopback web server that answers every request with
// a page whose Server header, title and generator are the values above,
// written byte for byte as a hostile server would write them, and returns
// its port. Go's own server is not used, because it is entitled to tidy a
// header value.
func rawWebServer(t *testing.T) string {
	t.Helper()
	body := "<html><head><title>" + sentTitle + `</title><meta name="generator" content="` + sentGenerator + `"></head><body>hi</body></html>`
	answer := "HTTP/1.1 200 OK\r\nServer: " + sentServer + "\r\nContent-Type: text/html\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				// Read the request line and the header fields, then answer.
				// Anything that is not an HTTP request is left unanswered.
				request := textproto.NewReader(bufio.NewReader(c))
				if _, err := request.ReadLine(); err != nil {
					return
				}
				if _, err := request.ReadMIMEHeader(); err != nil {
					return
				}
				_, _ = c.Write([]byte(answer))
			}()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// TestEveryFormatTellsAnEscapeFromItsLookalike scans an SSH server and a web
// server whose fields hold an escape character and the four characters that
// look like one, with colour on, and writes every format. For each field:
//
//   - the JSON lines read back to exactly what the service sent;
//   - the readable report on the screen and in its file, the XML, the HTML
//     report and, for the product, the line form show the value as
//     output.Sanitise writes it, \x1b and \u{9b} for the characters sent
//     and \\x1b and \\u{9b} for the typed ones, and never the doubled form
//     a field escaped twice reads;
//   - no file holds any of those characters raw, and with RaadMap's own
//     colours taken out the screen holds nothing a terminal could act on.
func TestEveryFormatTellsAnEscapeFromItsLookalike(t *testing.T) {
	plainEnvironment(t)
	sshPort := greeter(t, "SSH-2.0-"+sentSoftware+" "+sentComment+"\r\n")
	webPort := rawWebServer(t)
	base := filepath.Join(t.TempDir(), "all")
	args := append(append([]string{}, quick...), "--color", "always", "-oA", base, "-p", sshPort+","+webPort, "127.0.0.1")
	got := runSeen(terminals, args...)
	if got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}

	scan := readScan(t, base+".jsonl")
	var ssh *output.SSHInfo
	var web *output.HTTPInfo
	var product string
	for _, rec := range scan.Records {
		switch {
		case rec.SSH != nil:
			ssh = rec.SSH
		case rec.HTTP != nil:
			web, product = rec.HTTP, rec.Product
		}
	}
	if ssh == nil || web == nil {
		t.Fatalf("the JSON lines lack the SSH or the web detail:\n%s", got.stdout)
	}
	sent := map[string]string{
		"the SSH software": sentSoftware, "the SSH comment": sentComment,
		"the Server header": sentServer, "the page title": sentTitle, "the generator": sentGenerator,
		"the product": sentServer,
	}
	read := map[string]string{
		"the SSH software": ssh.Software, "the SSH comment": ssh.Comment,
		"the Server header": web.Server, "the page title": web.Title, "the generator": web.Generator,
		"the product": product,
	}
	for field, want := range sent {
		if read[field] != want {
			t.Errorf("the JSON lines read %s back as %q, want %q as the service sent it", field, read[field], want)
		}
	}

	files := map[string]string{"the screen": colour.Strip(got.stdout)}
	for _, ext := range []string{".txt", ".xml", ".html", ".grep", ".jsonl"} {
		held, err := os.ReadFile(base + ext)
		if err != nil {
			t.Fatal(err)
		}
		files[ext] = string(held)
		if strings.ContainsAny(files[ext], "\x1b\x07\u009b") {
			t.Errorf("the %s file holds an escape character, a bell or a C1 control character raw", ext)
		}
	}
	wantSafeForATerminal(t, "the screen with RaadMap's colours taken out", files["the screen"])
	wantSafeForATerminal(t, "standard error with RaadMap's colours taken out", colour.Strip(got.stderr))

	carried := map[string][]string{
		"the screen": {"the SSH software", "the SSH comment", "the Server header", "the page title", "the generator", "the product"},
		".txt":       {"the SSH software", "the SSH comment", "the Server header", "the page title", "the generator", "the product"},
		".xml":       {"the SSH software", "the SSH comment", "the Server header", "the page title", "the generator", "the product"},
		".html":      {"the SSH software", "the SSH comment", "the Server header", "the page title", "the generator", "the product"},
		".grep":      {"the product"},
	}
	for format, fields := range carried {
		for _, field := range fields {
			shown := output.Sanitise(sent[field])
			if !strings.Contains(shown, `\x1b`) || !strings.Contains(shown, `\\x1b`) || !strings.Contains(shown, `\u{9b}`) || !strings.Contains(shown, `\\u{9b}`) {
				t.Fatalf("%q does not write the two apart, so the test proves nothing", shown)
			}
			if !strings.Contains(files[format], shown) {
				t.Errorf("%s does not show %s as %s", format, field, shown)
			}
			if twice := output.Sanitise(shown); strings.Contains(files[format], twice) {
				t.Errorf("%s shows %s escaped twice, %s, which reads as the typed characters", format, field, twice)
			}
		}
	}
}
