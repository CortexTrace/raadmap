package sshmsg

import (
	"strconv"
	"strings"
)

// AlgorithmKey names one algorithm of one kind: "kex" (key exchange),
// "key" (host key), "enc" (cipher) or "mac" (message authentication).
type AlgorithmKey struct {
	Kind string
	Name string
}

// Stages gives the releases of one implementation in which an algorithm
// first appeared, was switched off by default and was removed. An empty
// string means none is recorded.
type Stages struct {
	Added    string
	Disabled string
	Removed  string
}

// Releases gives the stages of one algorithm in the three implementations
// the table records.
type Releases struct {
	OpenSSH  Stages
	Dropbear Stages
	LibSSH   Stages
}

// Implementations the release table records, by the product name the
// fingerprint database reports for each.
const (
	ProductOpenSSH  = "OpenSSH"
	ProductDropbear = "Dropbear SSH"
	ProductLibSSH   = "libssh"
)

// stagesOf returns the stages of an algorithm in the implementation
// product names, and whether the table records it there.
func stagesOf(key AlgorithmKey, product string) (Stages, bool) {
	r, ok := convertedAlgorithms[key]
	if !ok {
		return Stages{}, false
	}
	var s Stages
	switch {
	case strings.EqualFold(product, ProductOpenSSH):
		s = r.OpenSSH
	case strings.EqualFold(product, ProductDropbear), strings.EqualFold(product, "Dropbear"):
		s = r.Dropbear
	case strings.EqualFold(product, ProductLibSSH):
		s = r.LibSSH
	default:
		return Stages{}, false
	}
	return s, s.Added != ""
}

// offered lists every algorithm a key exchange initialisation offers, by
// kind.
func (k KexInit) offered() []AlgorithmKey {
	var out []AlgorithmKey
	add := func(kind string, first, second []string) {
		for _, name := range Union(first, second) {
			out = append(out, AlgorithmKey{Kind: kind, Name: name})
		}
	}
	add("kex", k.KeyExchange, nil)
	add("key", k.HostKeys, nil)
	add("enc", k.CiphersIn, k.CiphersOut)
	add("mac", k.MACsIn, k.MACsOut)
	return out
}

// Newest returns the newest release of product in which an algorithm the
// server offers first appeared, with that algorithm: a server that offers
// it runs that release or a later one. It reports false when none of the
// offered algorithms has a recorded first release for product.
func (k KexInit) Newest(product string) (release, algorithm string, ok bool) {
	for _, key := range k.offered() {
		s, found := stagesOf(key, product)
		if !found {
			continue
		}
		if !ok || CompareReleases(s.Added, release) > 0 {
			release, algorithm, ok = s.Added, key.Name, true
		}
	}
	return release, algorithm, ok
}

// Contradiction is an algorithm a server offers that the release it names
// in its identification string could not offer: one that first appeared
// in a later release, or one removed before it.
type Contradiction struct {
	// Algorithm is the algorithm's name.
	Algorithm string
	// Added is the release it first appeared in, when that is later than
	// the one named; Removed the release it was removed in, when that is
	// not later than the one named.
	Added   string
	Removed string
}

// Contradictions lists the algorithms the server offers that release of
// product could not have offered. A real server never has any; a program
// that only imitates an SSH server's identification string often does.
func (k KexInit) Contradictions(product, release string) []Contradiction {
	if release == "" {
		return nil
	}
	var out []Contradiction
	for _, key := range k.offered() {
		s, found := stagesOf(key, product)
		if !found {
			continue
		}
		switch {
		case CompareReleases(s.Added, release) > 0:
			out = append(out, Contradiction{Algorithm: key.Name, Added: s.Added})
		case s.Removed != "" && CompareReleases(s.Removed, release) <= 0:
			out = append(out, Contradiction{Algorithm: key.Name, Removed: s.Removed})
		}
	}
	return out
}

// CompareReleases compares two dotted release numbers ("7.4", "2018.76",
// "9.6p1"), number by number, and returns -1, 0 or 1. A suffix after the
// digits of a number (the "p1" of a portable release) is ignored.
func CompareReleases(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(as), len(bs)) {
		x, y := releaseNumber(as, i), releaseNumber(bs, i)
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}

// releaseNumber returns the leading digits of parts[i] as a number, or 0.
func releaseNumber(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	p := parts[i]
	end := 0
	for end < len(p) && p[end] >= '0' && p[end] <= '9' {
		end++
	}
	n, err := strconv.Atoi(p[:end])
	if err != nil {
		return 0
	}
	return n
}
