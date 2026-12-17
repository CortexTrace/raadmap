package jarm

import (
	"encoding/binary"
	"strings"
	"testing"
)

// TestHashMatchesTheReference checks the hash of ten readings against the
// fingerprint the reference implementation computed for the same server
// (a Go TLS test server), whose readings these are.
func TestHashMatchesTheReference(t *testing.T) {
	raw := strings.Split("cca8|0303|http/1.1|0023-ff01-0017-0010-000b-0000,cca8|0303|http/1.1|0023-ff01-0017-0010-000b-0000,|||,|||,|||,|||,1303|0303||002b-0033,1303|0303||002b-0033,|||,1303|0303||002b-0033", ",")
	const want = "3fd3fd00000000000043d43d00043d32c43d8acf7f98719049050401317871"
	if got := Hash(raw); got != want {
		t.Errorf("Hash = %s, want %s", got, want)
	}
	empty := make([]string, len(probes))
	for i := range empty {
		empty[i] = emptyAnswer
	}
	if got := Hash(empty); got != Empty || len(got) != Length {
		t.Errorf("no answers hash to %q", got)
	}
}

func TestReorder(t *testing.T) {
	list := []int{1, 2, 3, 4, 5}
	cases := map[string][]int{
		"FORWARD": {1, 2, 3, 4, 5}, "REVERSE": {5, 4, 3, 2, 1}, "BOTTOM_HALF": {4, 5},
		"TOP_HALF": {3, 2, 1}, "MIDDLE_OUT": {3, 4, 2, 5, 1},
	}
	for order, want := range cases {
		got := reorder(list, order)
		if len(got) != len(want) {
			t.Errorf("%s: %v, want %v", order, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%s: %v, want %v", order, got, want)
				break
			}
		}
	}
	if got := reorder([]int{1, 2, 3, 4}, "MIDDLE_OUT"); len(got) != 4 || got[0] != 3 || got[1] != 2 || got[2] != 4 || got[3] != 1 {
		t.Errorf("MIDDLE_OUT of an even list: %v", got)
	}
}

func TestClientHelloLengths(t *testing.T) {
	for i, p := range probes {
		hello := clientHello(p, "example.test")
		if hello[0] != 0x16 || int(binary.BigEndian.Uint16(hello[3:5])) != len(hello)-5 {
			t.Errorf("hello %d: record length does not match", i)
		}
		inner := int(hello[6])<<16 | int(hello[7])<<8 | int(hello[8])
		if hello[5] != 0x01 || inner != len(hello)-9 {
			t.Errorf("hello %d: handshake length does not match", i)
		}
	}
}

func TestReadServerHello(t *testing.T) {
	ext := []byte{0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x10, 0x00, 0x0b, 0x00, 0x09, 0x08}
	ext = append(ext, "http/1.1"...)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 32)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0xcc, 0xa8, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x02, 0x00}, binary.BigEndian.AppendUint16(nil, uint16(len(body)))...)
	hs = append(hs, body...)
	rec := append([]byte{0x16, 0x03, 0x03}, binary.BigEndian.AppendUint16(nil, uint16(len(hs)))...)
	rec = append(rec, hs...)
	if got := readServerHello(rec); got != "cca8|0303|http/1.1|ff01-0010" {
		t.Errorf("readServerHello = %q", got)
	}
	if got := readServerHello([]byte{21, 3, 3, 0, 2, 2, 40}); got != emptyAnswer {
		t.Errorf("an alert reads %q", got)
	}
	if got := readServerHello(rec[:20]); got != emptyAnswer {
		t.Errorf("a cut answer reads %q", got)
	}
}
