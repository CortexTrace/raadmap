package scan

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMailServerRecordCarriesItsExtensions scans a server that behaves as
// the observed Postfix did (db/observations/postfix-alpine-3.20.yaml): it
// greets, and answers EHLO with its extensions. The record must carry what
// the reply states, and the server must have been asked on one connection
// and told goodbye.
func TestMailServerRecordCarriesItsExtensions(t *testing.T) {
	const (
		greeting = "220 mail.raadmap.test ESMTP Postfix\r\n"
		reply    = "250-mail.raadmap.test\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-STARTTLS\r\n" +
			"250-AUTH PLAIN LOGIN\r\n250 CHUNKING\r\n"
	)
	var mu sync.Mutex
	var sessions [][]string
	// The server records a session only once the client has closed it, which
	// can be after the identification has returned; served says it is done.
	served := make(chan struct{}, 1)
	port := listen(t, func(c net.Conn) {
		defer func() { served <- struct{}{} }()
		_, _ = c.Write([]byte(greeting))
		var lines []string
		scanner := bufio.NewScanner(c)
		for scanner.Scan() {
			lines = append(lines, scanner.Text())
			if strings.HasPrefix(scanner.Text(), "EHLO ") {
				_, _ = c.Write([]byte(reply))
			}
		}
		mu.Lock()
		sessions = append(sessions, lines)
		mu.Unlock()
	})
	res := identifyLocal(t, ProbeTarget("127.0.0.1", port, ""))
	rec := record(res)
	if rec.Service != "smtp" || rec.Product != "Postfix" {
		t.Errorf("identification = %s %q, want smtp Postfix", rec.Service, rec.Product)
	}
	want := "host name mail.raadmap.test; STARTTLS offered; sign-in mechanisms PLAIN LOGIN; message size limit 10240000 bytes; VRFY offered"
	if rec.Info != want {
		t.Errorf("info = %q, want %q", rec.Info, want)
	}
	select {
	case <-served:
	case <-time.After(testProbeTimeout):
		t.Fatal("the test server never finished its conversation")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sessions) != 1 || len(sessions[0]) != 2 || sessions[0][0] != "EHLO raadmap.invalid" || sessions[0][1] != "QUIT" {
		t.Errorf("server saw %q, want one connection with EHLO then QUIT", sessions)
	}
}
