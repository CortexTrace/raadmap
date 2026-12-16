package probe

import (
	"bytes"
	"slices"
)

// Capability questions. A mail or file transfer server opens with a
// greeting, and its protocol defines one command a client sends next to
// learn what the server supports: EHLO for SMTP, FEAT for FTP, CAPA for
// POP3 and CAPABILITY for IMAP. Every ordinary client sends it before
// anything else, none of them needs a sign-in, and none changes anything
// on the server. RaadMap asks it on the connection the greeting arrived
// on, then ends the session with the protocol's own goodbye, so a port
// costs no extra connection.
//
// The reply is appended to the greeting and kept under the greeting
// probe's name. The database's greeting entries are anchored at the start
// of the answer, so they match as before, and their details read the
// reply's lines (see docs/DATABASE.md, "Extra information").

// Ports where a mail or file transfer protocol is registered with IANA.
// A greeting on one of them is taken for that protocol even when its text
// does not say so.
const (
	portFTP        = 21
	portSMTP       = 25
	portSMTPS      = 465 // "submissions", RFC 8314
	portSubmission = 587
	portFTPS       = 990
)

// How each protocol's greeting starts.
const (
	// readyReplyCode opens an SMTP greeting (RFC 5321 s4.2) and an FTP
	// greeting (RFC 959 s5.4) alike.
	readyReplyCode = "220"
	// pop3GreetingPrefix opens a POP3 greeting (RFC 1939 s4).
	pop3GreetingPrefix = "+OK"
	// imapGreetingPrefix opens an IMAP greeting (RFC 3501 s7.1.1).
	imapGreetingPrefix = "* OK"
	// imapCapabilityCode is the response code in which an IMAP greeting
	// may already list the capabilities (RFC 3501 s7.1).
	imapCapabilityCode = "[CAPABILITY "
)

// clientDomain is the name RaadMap gives for itself in EHLO. It names
// RaadMap honestly, under the top-level domain RFC 2606 reserves for
// names that must never resolve, so it can be mistaken for no real host.
const clientDomain = "raadmap.invalid"

// imapTag labels RaadMap's two IMAP commands (RFC 3501 s2.2.1). A server
// repeats the tag in its answer, and the recorded observations hold it, so
// it stays as it was when they were made.
const imapTag = "TM"

// capabilityQuestion is one protocol's question and how to end the session.
type capabilityQuestion struct {
	// service is the protocol's name.
	service string
	// spec is the document the question and the goodbye follow; it is
	// part of the greeting probe's recorded specification.
	spec string
	// greets reports whether greeting, received on port, is this
	// protocol's greeting and still leaves the question worth asking.
	greets func(greeting []byte, port int) bool
	// ask is the question and bye the command that ends the session.
	ask, bye string
	// complete reports whether the reply to ask has arrived whole.
	complete func(reply []byte) bool
}

// capabilityQuestions are tried in this order; at most one applies. SMTP
// comes before FTP because both greet with reply code 220.
var capabilityQuestions = []capabilityQuestion{
	{
		service:  "smtp",
		spec:     "RFC 5321 s4.1.1.1 (EHLO) and s4.1.1.10 (QUIT)",
		greets:   greetsSMTP,
		ask:      "EHLO " + clientDomain + "\r\n",
		bye:      "QUIT\r\n",
		complete: replyComplete,
	},
	{
		service:  "ftp",
		spec:     "RFC 2389 s3 (FEAT, allowed before sign-in) and RFC 959 s4.1.1 (QUIT)",
		greets:   greetsFTP,
		ask:      "FEAT\r\n",
		bye:      "QUIT\r\n",
		complete: replyComplete,
	},
	{
		service:  "pop3",
		spec:     "RFC 2449 s5 (CAPA, allowed before sign-in) and RFC 1939 s4 (QUIT)",
		greets:   greetsPOP3,
		ask:      "CAPA\r\n",
		bye:      "QUIT\r\n",
		complete: pop3ReplyComplete,
	},
	{
		service:  "imap",
		spec:     "RFC 3501 s6.1.1 (CAPABILITY) and s6.1.3 (LOGOUT)",
		greets:   greetsIMAPWithoutCapabilities,
		ask:      imapTag + "1 CAPABILITY\r\n",
		bye:      imapTag + "2 LOGOUT\r\n",
		complete: imapReplyComplete,
	},
}

// continueGreeting carries on a conversation the server opened, when its
// first words are those of a protocol whose client speaks next: an SSH
// server is sent RaadMap's identification string (continueSSH), a mail or
// file transfer server its protocol's capability question
// (askCapabilities). Anything else is returned as it is.
func (s *session) continueGreeting(first []byte) []byte {
	if extended := s.continueSSH(first); len(extended) != len(first) {
		return extended
	}
	return s.askCapabilities(first)
}

// capabilitySpecs joins the specifications of every capability question,
// for the greeting probe's record of what it follows.
func capabilitySpecs() string {
	var b bytes.Buffer
	for _, q := range capabilityQuestions {
		b.WriteString("; " + q.spec)
	}
	return b.String()
}

// askCapabilities carries on a conversation the server opened. greeting is
// what the server said first; when it is the greeting of a protocol that
// has a capability question, RaadMap asks it, reads the reply, sends the
// protocol's goodbye and returns the greeting with the reply after it.
// Any other greeting is returned as it is, and nothing is sent. Nothing is
// sent either when Config.SkipCapabilityQuestions is set.
func (s *session) askCapabilities(greeting []byte) []byte {
	if s.cfg.SkipCapabilityQuestions {
		return greeting
	}
	for _, q := range capabilityQuestions {
		if !q.greets(greeting, s.target.Port) {
			continue
		}
		if !s.send([]byte(q.ask)) {
			return greeting
		}
		reply := s.readUntil(s.cfg.Timeout, q.complete)
		// The goodbye is a courtesy: the answer is already in hand, so
		// whether it arrives does not matter.
		s.send([]byte(q.bye))
		return capBytes(slices.Concat(greeting, reply))
	}
	return greeting
}

// greetsSMTP reports whether greeting is an SMTP server's: reply code 220
// (RFC 5321 s4.2) on a line that names the protocol, as servers
// conventionally do ("220 host ESMTP Postfix"), or on a mail port.
//
// The greeting must have arrived whole. A server may send it in parts,
// "220-" lines first and the final "220 " line seconds later, precisely to
// see which clients speak before their turn (Postfix's postscreen does),
// and a client that does can be refused afterwards. RaadMap never speaks
// into a greeting that is still in progress.
func greetsSMTP(greeting []byte, port int) bool {
	if !bytes.HasPrefix(greeting, []byte(readyReplyCode)) || !replyComplete(greeting) {
		return false
	}
	if port == portSMTP || port == portSMTPS || port == portSubmission {
		return true
	}
	return containsWord(greeting, "SMTP") || containsWord(greeting, "ESMTP")
}

// greetsFTP reports whether greeting is an FTP server's: reply code 220
// (RFC 959 s5.4) that is not an SMTP greeting, on a line that names the
// protocol or on an FTP port. FTP and SMTP share the code, so a 220 line
// that names neither on an unassigned port is left alone. As for SMTP, the
// greeting must have arrived whole.
func greetsFTP(greeting []byte, port int) bool {
	if !bytes.HasPrefix(greeting, []byte(readyReplyCode)) || !replyComplete(greeting) || greetsSMTP(greeting, port) {
		return false
	}
	if port == portFTP || port == portFTPS {
		return true
	}
	return bytes.Contains(bytes.ToLower(greeting), []byte("ftp"))
}

// greetsPOP3 reports whether greeting is a POP3 server's whole greeting
// line (RFC 1939 s4).
func greetsPOP3(greeting []byte, _ int) bool {
	return bytes.HasPrefix(greeting, []byte(pop3GreetingPrefix)) && endsLine(greeting)
}

// greetsIMAPWithoutCapabilities reports whether greeting is an IMAP
// server's whole greeting line and does not already list its capabilities,
// as most servers do in a response code (RFC 3501 s7.1); asking again
// would tell nothing new.
func greetsIMAPWithoutCapabilities(greeting []byte, _ int) bool {
	return bytes.HasPrefix(greeting, []byte(imapGreetingPrefix)) && endsLine(greeting) &&
		!bytes.Contains(greeting, []byte(imapCapabilityCode))
}

// endsLine reports whether data ends at the end of a line, so that what
// arrived is not a line cut short.
func endsLine(data []byte) bool {
	return bytes.HasSuffix(data, []byte("\n"))
}

// containsWord reports whether text holds word, in any letter case, as a
// whole word: the "SMTP" inside "ESMTP" or inside a host name such as
// "smtpgw" does not count.
func containsWord(text []byte, word string) bool {
	upper := bytes.ToUpper(text)
	for offset := 0; ; {
		i := bytes.Index(upper[offset:], []byte(word))
		if i < 0 {
			return false
		}
		start, end := offset+i, offset+i+len(word)
		if (start == 0 || !isWordByte(upper[start-1])) && (end == len(upper) || !isWordByte(upper[end])) {
			return true
		}
		offset = end
	}
}

// isWordByte reports whether c is a letter or a digit.
func isWordByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// replyCodeDigits is the length of an SMTP or FTP reply code.
const replyCodeDigits = 3

// replyComplete reports whether an SMTP or FTP reply has arrived whole.
// Both protocols end a reply with a line of three digits followed by a
// space or nothing; every earlier line of a multi-line reply has a minus
// sign there or does not start with a code at all (RFC 5321 s4.2.1,
// RFC 959 s4.2).
func replyComplete(reply []byte) bool {
	if !bytes.HasSuffix(reply, []byte("\n")) {
		return false
	}
	lines := bytes.Split(bytes.TrimRight(reply, "\r\n"), []byte("\n"))
	last := bytes.TrimRight(lines[len(lines)-1], "\r")
	if len(last) < replyCodeDigits {
		return false
	}
	for _, c := range last[:replyCodeDigits] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(last) == replyCodeDigits || last[replyCodeDigits] == ' '
}

// pop3ReplyComplete reports whether the reply to CAPA has arrived whole:
// an error line, or a multi-line reply ended by a line holding only a
// full stop (RFC 1939 s3).
func pop3ReplyComplete(reply []byte) bool {
	if bytes.HasPrefix(reply, []byte("-ERR")) {
		return bytes.HasSuffix(reply, []byte("\n"))
	}
	return bytes.HasSuffix(reply, []byte("\r\n.\r\n")) || bytes.Equal(reply, []byte(".\r\n"))
}

// imapReplyComplete reports whether the reply to CAPABILITY has arrived
// whole: it ends with the line that carries RaadMap's tag
// (RFC 3501 s2.2.2).
func imapReplyComplete(reply []byte) bool {
	if !bytes.HasSuffix(reply, []byte("\n")) {
		return false
	}
	lines := bytes.Split(bytes.TrimRight(reply, "\r\n"), []byte("\n"))
	return bytes.HasPrefix(lines[len(lines)-1], []byte(imapTag+"1 "))
}
