package sshmsg

import "testing"

func TestCompareReleases(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"7.4", "7.4", 0}, {"7.4", "7.10", -1}, {"9.6p1", "9.6", 0}, {"2018.76", "2016.74", 1}, {"6", "6.0", 0},
	}
	for _, c := range cases {
		if got := CompareReleases(c.a, c.b); got != c.want {
			t.Errorf("CompareReleases(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestContradictionsAndNewest(t *testing.T) {
	// An offer naming OpenSSH 6.0 but carrying curve25519-sha256 (first in
	// 7.4 by the table) contradicts its release.
	kex := KexInit{KeyExchange: []string{"curve25519-sha256", "diffie-hellman-group14-sha1"}, HostKeys: []string{"ssh-rsa"}}
	got := kex.Contradictions(ProductOpenSSH, "6.0p1")
	if len(got) != 1 || got[0].Algorithm != "curve25519-sha256" || got[0].Added != "7.4" {
		t.Errorf("contradictions for 6.0p1: %+v", got)
	}
	if got := kex.Contradictions(ProductOpenSSH, "9.6p1"); len(got) != 0 {
		t.Errorf("a 9.6p1 server may offer these: %+v", got)
	}
	if got := kex.Contradictions("Some SSH", "1.0"); got != nil {
		t.Errorf("a product the table does not record has no contradictions: %+v", got)
	}
	release, algorithm, ok := kex.Newest(ProductOpenSSH)
	if !ok || release != "7.4" || algorithm != "curve25519-sha256" {
		t.Errorf("Newest = %q %q %v", release, algorithm, ok)
	}
	// diffie-hellman-group1-sha1 was removed from OpenSSH in 6.9.
	old := KexInit{KeyExchange: []string{"diffie-hellman-group1-sha1"}}
	if got := old.Contradictions(ProductOpenSSH, "9.2p1"); len(got) != 1 || got[0].Removed != "6.9" {
		t.Errorf("a removed algorithm: %+v", got)
	}
}
