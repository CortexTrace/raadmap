package probe

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// TestNetBIOSName checks the encoding of the name every SMB server answers
// to against the form RFC 1001 s14.1 gives: "*SMBSERVER" padded with
// spaces and the suffix 0x20, each half byte written as a letter.
func TestNetBIOSName(t *testing.T) {
	got := string(netbiosName("*SMBSERVER", 0x20))
	want := "\x20CKFDENECFDEFFCFGEFFCCACACACACACA\x00"
	if got != want {
		t.Fatalf("netbiosName = %q, want %q", got, want)
	}
	if n := len(netbiosSessionRequest()); n != 4+2*34 {
		t.Fatalf("session request is %d bytes, want %d", n, 4+2*34)
	}
}

// netbiosServer grants a NetBIOS session and answers each framed message
// that follows with the next of replies, recording every message it read.
// It serves one connection and reports the messages once the client has
// closed it.
func netbiosServer(t *testing.T, replies ...[]byte) (address string, received <-chan [][]byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	done := make(chan [][]byte, 1)
	go func() {
		var got [][]byte
		defer func() { done <- got }()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		answers := append([][]byte{{nbPositiveSession, 0, 0, 0}}, replies...)
		for i := 0; ; i++ {
			header := make([]byte, nbHeaderBytes)
			if _, err := io.ReadFull(c, header); err != nil {
				return
			}
			body := make([]byte, int(header[1])<<16|int(header[2])<<8|int(header[3]))
			if _, err := io.ReadFull(c, body); err != nil {
				return
			}
			got = append(got, append(header, body...))
			if i < len(answers) {
				_, _ = c.Write(answers[i])
			}
		}
	}()
	return ln.Addr().String(), done
}

// smb2Frame frames an SMB2 message of the given command whose body is
// rest, after a 64-byte header with nothing else set.
func smb2Frame(command byte, rest []byte) []byte {
	msg := append([]byte{0xFE, 'S', 'M', 'B', smbHeaderBytes, 0}, make([]byte, smbHeaderBytes-6)...)
	msg[12] = command
	msg = append(msg, rest...)
	return append([]byte{0, 0, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// runNetBIOS runs the netbios-session probe against address as port 139.
func runNetBIOS(t *testing.T, address string) []byte {
	t.Helper()
	r := NewRunner(Config{Timeout: 2 * time.Second, IdleGap: 100 * time.Millisecond})
	resp, err := r.Run(context.Background(), Target{Address: address, Port: portNetBIOSSession}, netbiosSession)
	if err != nil {
		t.Fatal(err)
	}
	return resp.Data
}

// TestNetBIOSSessionAsksForTheChallenge checks that, in the session it
// was granted, the probe sends NEGOTIATE and then SESSION_SETUP with an
// NTLM NEGOTIATE, on one connection, and that SplitNetBIOSSession gives
// back the two answers as the server sent them.
func TestNetBIOSSessionAsksForTheChallenge(t *testing.T) {
	negotiate := smb2Frame(0, []byte{0x41, 0, 1, 0, 0x11, 0x03})
	challenge := smb2Frame(smbCommandSessionSetup, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	address, received := netbiosServer(t, negotiate, challenge)
	answer := runNetBIOS(t, address)
	got := <-received
	if len(got) != 3 || got[0][0] != nbSessionRequest || !isSMB2Message(got[1]) || got[1][16] != 0 ||
		!isSMB2Message(got[2]) || got[2][16] != smbCommandSessionSetup || !bytes.Contains(got[2], []byte("NTLMSSP\x00\x01\x00\x00\x00")) {
		t.Fatalf("server read %d messages %x, want a session request, NEGOTIATE and SESSION_SETUP with an NTLM NEGOTIATE", len(got), got)
	}
	gotNegotiate, gotChallenge, ok := SplitNetBIOSSession(answer)
	if !ok || !bytes.Equal(gotNegotiate, negotiate) || !bytes.Equal(gotChallenge, challenge) {
		t.Errorf("SplitNetBIOSSession(%x) = %x, %x, %v", answer, gotNegotiate, gotChallenge, ok)
	}
}

// TestNetBIOSSessionStopsWithoutSMB2 checks that a server that answers
// NEGOTIATE with something other than SMB2 is sent nothing more.
func TestNetBIOSSessionStopsWithoutSMB2(t *testing.T) {
	smb1 := append([]byte{0, 0, 0, 40, 0xFF, 'S', 'M', 'B'}, make([]byte, 36)...)
	address, received := netbiosServer(t, smb1)
	answer := runNetBIOS(t, address)
	if got := <-received; len(got) != 2 {
		t.Errorf("server read %d messages, want the session request and NEGOTIATE only", len(got))
	}
	if negotiate, challenge, ok := SplitNetBIOSSession(answer); !ok || !bytes.Equal(negotiate, smb1) || challenge != nil {
		t.Errorf("SplitNetBIOSSession = %x, %x, %v", negotiate, challenge, ok)
	}
}

// TestSplitNetBIOSSessionRefusesOtherAnswers checks that an answer that is
// not a positive session response is not taken apart, and that a message
// cut short is returned as far as it goes.
func TestSplitNetBIOSSessionRefusesOtherAnswers(t *testing.T) {
	if _, _, ok := SplitNetBIOSSession([]byte{0x83, 0, 0, 1, 0x82}); ok {
		t.Error("a negative session response was taken apart")
	}
	cut := []byte{nbPositiveSession, 0, 0, 0, 0, 0, 1, 0, 0xFE, 'S'}
	if negotiate, challenge, ok := SplitNetBIOSSession(cut); !ok || !bytes.Equal(negotiate, cut[4:]) || challenge != nil {
		t.Errorf("a cut answer split into %x, %x, %v", negotiate, challenge, ok)
	}
}
