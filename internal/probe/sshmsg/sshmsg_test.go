package sshmsg

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// recorded returns one exchange RaadMap's collector recorded from a real
// server: its identification string and the key exchange initialisation
// that followed. The files hold the answer as the observation quotes it
// (see db/observations/openssh-*.yaml, probe ssh-kexinit).
func recorded(t *testing.T, name string) []byte {
	t.Helper()
	quoted, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	data, err := output.Unquote(strings.TrimRight(string(quoted), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRecordedDebian13Exchange(t *testing.T) {
	data := recorded(t, "openssh-10.0p2-debian-13.txt")
	id, rest, ok := ParseIdentification(data)
	if !ok {
		t.Fatal("identification string not found")
	}
	want := Identification{Protocol: "2.0", Software: "OpenSSH_10.0p2", Comment: "Debian-7+deb13u4", Distribution: "Debian", PackageRevision: "7+deb13u4"}
	if id != want {
		t.Errorf("identification = %+v, want %+v", id, want)
	}
	if !PacketComplete(rest) {
		t.Error("the recorded packet should be whole")
	}
	kex, err := ParseKexInit(rest)
	if err != nil {
		t.Fatal(err)
	}
	if kex.KeyExchange[0] != "mlkem768x25519-sha256" || !slices.Contains(kex.KeyExchange, "curve25519-sha256") {
		t.Errorf("key exchange = %q", kex.KeyExchange)
	}
	if !reflect.DeepEqual(kex.HostKeys, []string{"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"}) {
		t.Errorf("host keys = %q", kex.HostKeys)
	}
	if kex.CiphersIn[0] != "chacha20-poly1305@openssh.com" || !reflect.DeepEqual(kex.CiphersIn, kex.CiphersOut) {
		t.Errorf("ciphers = %q / %q", kex.CiphersIn, kex.CiphersOut)
	}
	if !slices.Contains(kex.MACsOut, "hmac-sha2-256-etm@openssh.com") {
		t.Errorf("MACs = %q", kex.MACsOut)
	}
	if !reflect.DeepEqual(kex.CompressionIn, []string{"none", "zlib@openssh.com"}) {
		t.Errorf("compression = %q", kex.CompressionIn)
	}
}

func TestRecordedUbuntuExchange(t *testing.T) {
	id, rest, ok := ParseIdentification(recorded(t, "openssh-9.6p1-ubuntu-24.04.txt"))
	if !ok || id.Software != "OpenSSH_9.6p1" || id.Distribution != "Ubuntu" || id.PackageRevision != "3ubuntu13.20" {
		t.Fatalf("identification = %+v, %v", id, ok)
	}
	kex, err := ParseKexInit(rest)
	if err != nil || len(kex.KeyExchange) == 0 || len(kex.HostKeys) == 0 || len(kex.CiphersIn) == 0 {
		t.Errorf("key exchange lists = %+v, %v", kex, err)
	}
}

// TestEveryTruncationIsHandled cuts a real exchange at every length. No
// cut may panic, and none short of the whole packet may yield lists.
func TestEveryTruncationIsHandled(t *testing.T) {
	data := recorded(t, "openssh-10.0p2-debian-13.txt")
	_, whole, _ := ParseIdentification(data)
	packetBytes := lengthBytes + int(binary.BigEndian.Uint32(whole))
	for cut := 0; cut <= len(data); cut++ {
		_, rest, ok := ParseIdentification(data[:cut])
		if !ok {
			continue
		}
		_, err := ParseKexInit(rest)
		if len(rest) < packetBytes && !errors.Is(err, ErrShort) {
			t.Fatalf("cut at %d of %d: err = %v, want ErrShort", cut, len(data), err)
		}
		if PacketComplete(rest) != (len(rest) >= packetBytes) {
			t.Fatalf("cut at %d: PacketComplete = %v", cut, PacketComplete(rest))
		}
	}
}

func TestParseIdentification(t *testing.T) {
	cases := []struct {
		in   string
		want Identification
		ok   bool
	}{
		{"SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n", Identification{"2.0", "OpenSSH_9.6p1", "Debian-4", "Debian", "4"}, true},
		{"SSH-2.0-OpenSSH_9.7\r\n", Identification{Protocol: "2.0", Software: "OpenSSH_9.7"}, true},
		{"SSH-1.99-Cisco-1.25\n", Identification{Protocol: "1.99", Software: "Cisco-1.25"}, true},
		{"SSH-2.0-dropbear_2024.85", Identification{Protocol: "2.0", Software: "dropbear_2024.85"}, true},
		{"Welcome\r\nto this host\r\nSSH-2.0-Example_1 note with spaces\r\n", Identification{Protocol: "2.0", Software: "Example_1", Comment: "note with spaces"}, true},
		{"SSH-2.0-OpenSSH_9.9 My-Server\r\n", Identification{Protocol: "2.0", Software: "OpenSSH_9.9", Comment: "My-Server"}, true},
		{"SSH-2.0-OpenSSH_9.9 Debian-\r\n", Identification{Protocol: "2.0", Software: "OpenSSH_9.9", Comment: "Debian-"}, true},
		{"SSH-2.0-Esc\x1b[31m_1 \x07bell\r\n", Identification{Protocol: "2.0", Software: "Esc\x1b[31m_1", Comment: "\x07bell"}, true},
		{`SSH-2.0-Typed\x1b[31m_1 \x07bell` + "\r\n", Identification{Protocol: "2.0", Software: `Typed\x1b[31m_1`, Comment: `\x07bell`}, true},
		{"", Identification{}, false},
		{"220 mail.example ESMTP\r\n", Identification{}, false},
		{"SSH-\r\n", Identification{}, false},
		{"SSH-2.0\r\n", Identification{}, false},
		{"SSH-2.0-\r\n", Identification{}, false},
		{"SSH--x\r\n", Identification{}, false},
		{"Not allowed at this time\r\n", Identification{}, false},
		{strings.Repeat("noise\r\n", maxPreambleLines+1) + "SSH-2.0-Late_1\r\n", Identification{}, false},
	}
	for _, c := range cases {
		got, _, ok := ParseIdentification([]byte(c.in))
		if ok != c.ok || got != c.want {
			t.Errorf("ParseIdentification(%q) = %+v, %v; want %+v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	long, _, ok := ParseIdentification([]byte("SSH-2.0-" + strings.Repeat("A", 5000) + "\r\n"))
	if !ok || len(long.Software) > maxFieldRunes {
		t.Errorf("an over-long identification was not bounded: %d bytes", len(long.Software))
	}
	_, rest, _ := ParseIdentification([]byte("SSH-2.0-X_1\r\nPACKET"))
	if string(rest) != "PACKET" {
		t.Errorf("rest = %q", rest)
	}
}

// kexPacket builds an SSH_MSG_KEXINIT packet from ten name-lists, for the
// tests that need a message no real server would send.
func kexPacket(lists ...string) []byte {
	payload := append([]byte{MsgKexInit}, make([]byte, cookieBytes)...)
	for _, list := range lists {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(list)))
		payload = append(payload, list...)
	}
	payload = append(payload, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	return frame(payload, minPaddingBytes)
}

// frame wraps a payload in the binary packet layout with the given padding.
func frame(payload []byte, padding int) []byte {
	packet := binary.BigEndian.AppendUint32(nil, uint32(paddingLengthBytes+len(payload)+padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	return append(packet, make([]byte, padding)...)
}

func TestParseKexInitDropsHostileNames(t *testing.T) {
	many := strings.TrimSuffix(strings.Repeat("alg,", MaxNames*3), ",")
	hostile := "good-1,\x1b[31mred,with space,,trailing\x00nul," + strings.Repeat("x", MaxNameBytes+1) + ",good-2@example.com"
	kex, err := ParseKexInit(kexPacket(hostile, many, "", "a", "b", "c", "d", "e", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kex.KeyExchange, []string{"good-1", "good-2@example.com"}) {
		t.Errorf("hostile names kept: %q", kex.KeyExchange)
	}
	if len(kex.HostKeys) != MaxNames {
		t.Errorf("%d names kept, limit %d", len(kex.HostKeys), MaxNames)
	}
	if kex.CiphersIn != nil || !reflect.DeepEqual(kex.CompressionOut, []string{"e"}) {
		t.Errorf("lists misplaced: %+v", kex)
	}
}

func TestParseKexInitRefusesBadPackets(t *testing.T) {
	good := kexPacket("a", "b", "c", "d", "e", "f", "g", "h", "", "")
	hugeLength := append([]byte{0xff, 0xff, 0xff, 0xff}, good[lengthBytes:]...)
	badPadding := slices.Clone(good)
	badPadding[lengthBytes] = 0xff
	tinyPadding := slices.Clone(good)
	tinyPadding[lengthBytes] = 0
	wrongType := slices.Clone(good)
	wrongType[lengthBytes+paddingLengthBytes] = 21
	listTooLong := kexPacket("a")
	binary.BigEndian.PutUint32(listTooLong[lengthBytes+paddingLengthBytes+1+cookieBytes:], 0xfffffff0)
	cases := map[string]struct {
		data []byte
		want error
	}{
		"nothing":               {nil, ErrShort},
		"length only":           {good[:lengthBytes], ErrShort},
		"cut short":             {good[:len(good)-1], ErrShort},
		"length beyond limit":   {hugeLength, ErrMalformed},
		"padding beyond length": {badPadding, ErrMalformed},
		"padding below minimum": {tinyPadding, ErrMalformed},
		"not a kexinit":         {wrongType, ErrNotKexInit},
		"empty payload":         {frame(nil, minPaddingBytes), ErrNotKexInit},
		"too few lists":         {kexPacket("a", "b"), ErrShort},
		"list longer than data": {listTooLong, ErrShort},
	}
	for name, c := range cases {
		if _, err := ParseKexInit(c.data); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	if _, err := ParseKexInit(good); err != nil {
		t.Errorf("a well-formed packet was refused: %v", err)
	}
	if !PacketComplete(hugeLength) {
		t.Error("a length that can never be satisfied must end the wait")
	}
}

func TestUnion(t *testing.T) {
	got := Union([]string{"a", "b"}, []string{"b", "c", "a", "d"})
	if !reflect.DeepEqual(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("Union = %q", got)
	}
	if got := Union(nil, nil); len(got) != 0 {
		t.Errorf("Union of nothing = %q", got)
	}
}
