package probe

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// lineServer greets, then answers each line a client sends with the reply
// scripted for it, and records the lines. An unscripted line gets no
// answer. It serves one connection.
func lineServer(t *testing.T, greeting string, replies map[string]string) (address string, received func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	lines := make(chan string, 16)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte(greeting))
		scanner := bufio.NewScanner(c)
		for scanner.Scan() {
			line := scanner.Text()
			lines <- line
			if reply, ok := replies[line]; ok {
				_, _ = c.Write([]byte(reply))
			}
		}
		close(lines)
	}()
	return ln.Addr().String(), func() []string {
		var got []string
		for {
			select {
			case line, open := <-lines:
				if !open {
					return got
				}
				got = append(got, line)
			case <-time.After(time.Second):
				return got
			}
		}
	}
}

// runGreeting runs the greeting probe against address as if it were port.
func runGreeting(t *testing.T, address string, port int) string {
	t.Helper()
	r := NewRunner(Config{Timeout: time.Second, GreetingWait: 400 * time.Millisecond, IdleGap: 100 * time.Millisecond})
	resp, err := r.Run(context.Background(), Target{Address: address, Port: port}, Greeting())
	if err != nil {
		t.Fatal(err)
	}
	return string(resp.Data)
}

// Replies recorded from Postfix 3.9.11 and vsftpd 3.0.5
// (db/observations/postfix-alpine-3.20.yaml, vsftpd-alpine-3.20.yaml), and
// the examples of RFC 2449 s5 and RFC 3501 s6.1.1.
const (
	postfixGreeting = "220 mail.raadmap.test ESMTP Postfix\r\n"
	postfixEHLO     = "250-mail.raadmap.test\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n" +
		"250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING\r\n"
	vsftpdGreeting = "220 (vsFTPd 3.0.5)\r\n"
	vsftpdFEAT     = "211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n"
	pop3Greeting   = "+OK POP3 server ready\r\n"
	pop3CAPA       = "+OK Capability list follows\r\nTOP\r\nUSER\r\nSASL CRAM-MD5 KERBEROS_V4\r\nUIDL\r\nSTLS\r\n.\r\n"
	imapGreeting   = "* OK IMAP4rev1 Service Ready\r\n"
	imapCapability = "* CAPABILITY IMAP4rev1 STARTTLS AUTH=GSSAPI LOGINDISABLED\r\nTM1 OK CAPABILITY completed\r\n"
)

func TestCapabilityQuestionIsAskedOnTheGreetingConnection(t *testing.T) {
	cases := []struct {
		name, greeting, ask, reply, bye string
		port                            int
	}{
		{"SMTP", postfixGreeting, "EHLO raadmap.invalid", postfixEHLO, "QUIT", 2525},
		{"SMTP named only by its port", "220 mail.example.test ready\r\n", "EHLO raadmap.invalid", postfixEHLO, "QUIT", 25},
		{"SMTP with a greeting of several lines", "220-mail.example.test ESMTP\r\n220 ready\r\n", "EHLO raadmap.invalid", postfixEHLO, "QUIT", 2525},
		{"FTP", vsftpdGreeting, "FEAT", vsftpdFEAT, "QUIT", 2121},
		{"FTP named only by its port", "220 Welcome\r\n", "FEAT", vsftpdFEAT, "QUIT", 21},
		{"POP3", pop3Greeting, "CAPA", pop3CAPA, "QUIT", 1110},
		{"IMAP without capabilities in its greeting", imapGreeting, "TM1 CAPABILITY", imapCapability, "TM2 LOGOUT", 1143},
	}
	for _, c := range cases {
		address, received := lineServer(t, c.greeting, map[string]string{c.ask: c.reply})
		got := runGreeting(t, address, c.port)
		if got != c.greeting+c.reply {
			t.Errorf("%s: answer = %q, want the greeting then the reply", c.name, got)
		}
		if lines := received(); len(lines) != 2 || lines[0] != c.ask || lines[1] != c.bye {
			t.Errorf("%s: server received %q, want %q then %q", c.name, lines, c.ask, c.bye)
		}
	}
}

func TestCapabilityQuestionsCanBeSwitchedOff(t *testing.T) {
	address, received := lineServer(t, postfixGreeting, map[string]string{"EHLO raadmap.invalid": postfixEHLO})
	r := NewRunner(Config{Timeout: time.Second, GreetingWait: 400 * time.Millisecond, IdleGap: 100 * time.Millisecond, SkipCapabilityQuestions: true})
	resp, err := r.Run(context.Background(), Target{Address: address, Port: portSMTP}, Greeting())
	if err != nil {
		t.Fatal(err)
	}
	if got := string(resp.Data); got != postfixGreeting {
		t.Errorf("answer = %q, want the greeting alone", got)
	}
	if lines := received(); len(lines) != 0 {
		t.Errorf("server received %q, want nothing sent on the greeting connection", lines)
	}
}

func TestNoQuestionWhereNoneApplies(t *testing.T) {
	cases := []struct {
		name, greeting string
		port           int
	}{
		{"IMAP that lists its capabilities already", "* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n", 143},
		{"a 220 line that names neither protocol on an unassigned port", "220 Welcome to the service\r\n", 4000},
		{"a host name that merely contains smtp", "220 smtpgw01.example.test ready\r\n", 4000},
		// A greeting sent in parts: the final "220 " line has not come yet,
		// so it is not RaadMap's turn to speak.
		{"an SMTP greeting still in progress", "220-mail.example.test ESMTP\r\n", 25},
		{"an FTP greeting still in progress", "220-Welcome to the FTP service\r\n", 21},
		{"a greeting cut off mid-line", "220 mail.example.test ESMT", 25},
		{"a POP3 greeting cut off mid-line", "+OK POP3 server rea", 110},
		{"an IMAP greeting cut off mid-line", "* OK IMAP4rev1 Serv", 143},
		{"MySQL", "J\x00\x00\x00\x0a8.4.13\x00", 3306},
		{"VNC", "RFB 003.008\n", 5900},
		{"nothing", "", 25},
	}
	for _, c := range cases {
		address, received := lineServer(t, c.greeting, nil)
		if got := runGreeting(t, address, c.port); got != c.greeting {
			t.Errorf("%s: answer = %q, want the greeting alone", c.name, got)
		}
		if lines := received(); len(lines) != 0 {
			t.Errorf("%s: RaadMap sent %q to a server it should only listen to", c.name, lines)
		}
	}
}

// TestSilentServerDoesNotHoldTheProbe covers a server that greets and then
// never answers the question: the probe returns the greeting once its
// timeout has passed, having still said goodbye.
func TestSilentServerDoesNotHoldTheProbe(t *testing.T) {
	address, received := lineServer(t, postfixGreeting, nil)
	start := time.Now()
	if got := runGreeting(t, address, 25); got != postfixGreeting {
		t.Errorf("answer = %q, want the greeting alone", got)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("probe took %s", elapsed)
	}
	if lines := received(); len(lines) != 2 || lines[1] != "QUIT" {
		t.Errorf("server received %q, want the question and the goodbye", lines)
	}
}

func TestReplyCompleteness(t *testing.T) {
	complete := []string{postfixEHLO, vsftpdFEAT, "250 ok\r\n", "500 unknown command\r\n", "211\r\n", "250 bare line feed\n"}
	for _, reply := range complete {
		if !replyComplete([]byte(reply)) {
			t.Errorf("replyComplete(%q) = false", reply)
		}
	}
	incomplete := []string{"", "250-first\r\n", "250-first\r\n250 sec", "211-Features:\r\n EPSV\r\n", "25\r\n", "abc def\r\n", "250x\r\n"}
	for _, reply := range incomplete {
		if replyComplete([]byte(reply)) {
			t.Errorf("replyComplete(%q) = true", reply)
		}
	}
	if !pop3ReplyComplete([]byte(pop3CAPA)) || !pop3ReplyComplete([]byte("-ERR unknown command\r\n")) {
		t.Error("pop3ReplyComplete refuses a whole reply")
	}
	for _, reply := range []string{"", "+OK\r\nTOP\r\n", "-ERR unkn", "+OK list\r\n.x\r\n"} {
		if pop3ReplyComplete([]byte(reply)) {
			t.Errorf("pop3ReplyComplete(%q) = true", reply)
		}
	}
	if !imapReplyComplete([]byte(imapCapability)) || !imapReplyComplete([]byte("TM1 BAD unknown command\r\n")) {
		t.Error("imapReplyComplete refuses a whole reply")
	}
	for _, reply := range []string{"", "* CAPABILITY IMAP4rev1\r\n", "* CAPABILITY IMAP4rev1\r\nTM1 OK", "XTM1 OK\r\n"} {
		if imapReplyComplete([]byte(reply)) {
			t.Errorf("imapReplyComplete(%q) = true", reply)
		}
	}
}

func TestContainsWord(t *testing.T) {
	yes := []string{"220 host ESMTP Postfix", "220 host smtp ready", "SMTP", "220-ESMTP"}
	for _, line := range yes {
		if !containsWord([]byte(line), "SMTP") && !containsWord([]byte(line), "ESMTP") {
			t.Errorf("%q should name the protocol", line)
		}
	}
	no := []string{"220 smtpgw01 ready", "220 mysmtp", "220 ESMTPS9", ""}
	for _, line := range no {
		if containsWord([]byte(line), "SMTP") || containsWord([]byte(line), "ESMTP") {
			t.Errorf("%q should not name the protocol", line)
		}
	}
}

func TestEveryCapabilityQuestionIsDocumented(t *testing.T) {
	for _, q := range capabilityQuestions {
		if q.service == "" || !strings.Contains(q.spec, "RFC") || !strings.HasSuffix(q.ask, "\r\n") || !strings.HasSuffix(q.bye, "\r\n") {
			t.Errorf("capability question %+v lacks a service, a specification or a line ending", q.service)
		}
		if !strings.Contains(Greeting().Spec, q.spec) {
			t.Errorf("the greeting probe's specification does not cite %q", q.spec)
		}
	}
}
