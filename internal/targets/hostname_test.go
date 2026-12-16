package targets

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// askedResolver is a resolver that answers every name with a loopback
// address and keeps the names it was asked about.
type askedResolver struct {
	// asked lists the names looked up, in order.
	asked []string
}

// LookupNetIP implements Resolver.
func (r *askedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.asked = append(r.asked, host)
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// Lengths a DNS name may reach and the first it may not.
const (
	longestLabel = 63
	longestName  = 253
)

// nameOf returns a host name of the given length, made of labels of the
// longest length.
func nameOf(length int) string {
	var b strings.Builder
	for b.Len() < length {
		if b.Len() > 0 {
			b.WriteString(".")
		}
		b.WriteString(strings.Repeat("a", min(longestLabel, length-b.Len())))
	}
	return b.String()
}

// notHostNames lists words that are no address, range or block and cannot
// be a DNS name either, each with a part of the reason the refusal gives.
var notHostNames = map[string]string{
	"two words":             "a space",
	"tab\there":             "a control character",
	"bell\x07":              "a control character",
	"esc\x1b[2J":            "a control character",
	"nul\x00byte":           "a control character",
	"del\x7f":               "a control character",
	"m\u00fcnchen.example":  "outside ASCII",
	"bytes\xff\xfe":         "outside ASCII",
	"flip\u202e.example":    "outside ASCII",
	"host:80":               `":"`,
	"fe80::zz":              `":"`,
	"user@example.test":     `"@"`,
	"example.test?x":        `"?"`,
	`back\slash`:            `"\\"`,
	"quoted\"name":          `"""`,
	"star*.example.test":    `"*"`,
	"[::1]":                 `"["`,
	"a..b":                  "empty",
	".example.test":         "empty",
	"example.test..":        "empty",
	".":                     "empty",
	nameOf(longestName + 1): "254 characters",
	nameOf(4 * longestName): "at most 253",
	strings.Repeat("a", 64) + ".example.test": "64 characters",
}

// TestAWordThatCannotBeAHostNameIsRefusedBeforeAnyLookup gives the parser
// words that cannot be DNS names, as targets and as exclusions. Each is
// refused with a message that repeats the word and says what is wrong with
// it, and the resolver is never asked: not a scripted one, and not the
// system's, which a parser with no resolver of its own would go to.
func TestAWordThatCannotBeAHostNameIsRefusedBeforeAnyLookup(t *testing.T) {
	ctx := context.Background()
	for word, reason := range notHostNames {
		for _, family := range []Family{FamilyAny, FamilyIPv4, FamilyIPv6} {
			scripted := &askedResolver{}
			p := Parser{Resolver: scripted, Family: family}
			_, asTarget := p.Parse(ctx, []string{word})
			_, asExclusion := p.ParseExclusions(ctx, []string{word})
			for use, err := range map[string]error{"a target": asTarget, "an exclusion": asExclusion} {
				switch {
				case err == nil:
					t.Errorf("%q was accepted as %s", word, use)
				case !strings.Contains(err.Error(), output.EchoQuoted(word)) || !strings.Contains(err.Error(), "cannot be a host name") || !strings.Contains(err.Error(), reason):
					t.Errorf("%q as %s was refused with %q, want the word repeated, \"cannot be a host name\" and %q", word, use, err, reason)
				}
			}
			if len(scripted.asked) != 0 {
				t.Errorf("the resolver was asked about %q, which cannot be a host name", scripted.asked)
			}
		}
		// A parser as a real run makes it would go to the system's
		// resolver, and the guard of the tests would stop that.
		real := Parser{}
		if message := stoppedBy(func() { _, _ = real.Parse(ctx, []string{word}) }); message != "" {
			t.Errorf("%q reached the system's resolver: %s", word, message)
		}
		if message := stoppedBy(func() { _, _ = real.ParseExclusions(ctx, []string{word}) }); message != "" {
			t.Errorf("the exclusion %q reached the system's resolver: %s", word, message)
		}
	}
}

// TestAHostNameThatCanBeOneIsLookedUp checks the other side: every name a
// DNS name can be is handed to the resolver as it was written. That holds
// for capitals, a hyphen and an underscore, a label of digits, an
// internationalised name in its ASCII form, a name written in full with
// its final dot, and names of the longest lengths.
func TestAHostNameThatCanBeOneIsLookedUp(t *testing.T) {
	ctx := context.Background()
	names := []string{
		"localhost", "LocalHost", "localhost.", "a", "example.test", "a-b.example.test", "-a.example.test", "a-.example.test",
		"_dmarc.example.test", "under_score.example.test", "xn--mnchen-3ya.example", "1.2.3", "8.example.test", "999.1.1.1",
		nameOf(longestName), nameOf(longestName) + ".", strings.Repeat("a", longestLabel) + ".example.test",
	}
	scripted := &askedResolver{}
	p := Parser{Resolver: scripted}
	for _, name := range names {
		if _, err := p.Parse(ctx, []string{name}); err != nil {
			t.Errorf("%q can be a host name and was refused as a target: %v", name, err)
		}
		if _, err := p.ParseExclusions(ctx, []string{name}); err != nil {
			t.Errorf("%q can be a host name and was refused as an exclusion: %v", name, err)
		}
	}
	var want []string
	for _, name := range names {
		want = append(want, name, name)
	}
	if strings.Join(scripted.asked, "\n") != strings.Join(want, "\n") {
		t.Errorf("the resolver was asked about\n%q\nwant each name twice, as written:\n%q", scripted.asked, want)
	}
}
