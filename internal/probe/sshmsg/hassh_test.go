package sshmsg

import "testing"

// TestHASSHServer checks the digest against one worked outside Go, with
// printf 'a,b;c;d;none' | md5, and that the lists for data the client
// sends play no part.
func TestHASSHServer(t *testing.T) {
	k := KexInit{
		KeyExchange:    []string{"a", "b"},
		CiphersOut:     []string{"c"},
		CiphersIn:      []string{"ignored"},
		MACsOut:        []string{"d"},
		CompressionOut: []string{"none"},
	}
	const want = "27cf8f3fc7ebe14f501a91434b6d3d26"
	if got := k.HASSHServer(); got != want {
		t.Fatalf("HASSHServer() = %q, want %q", got, want)
	}
}
