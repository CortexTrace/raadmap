package cpe

import (
	"slices"
	"strings"
	"testing"
)

// idOpenSSH is the identifier most name tests use.
var idOpenSSH = ID{Part: PartApplication, Vendor: "openbsd", Product: "openssh"}

// TestForRelease checks the names built from versions real services state.
func TestForRelease(t *testing.T) {
	cases := []struct {
		id      ID
		version string
		want    string
	}{
		{idOpenSSH, "9.6p1", "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"},
		{idOpenSSH, "9.6", "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*"},
		{idOpenSSH, "", "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"},
		{ID{PartApplication, "apache", "http_server"}, "2.4.69", "cpe:2.3:a:apache:http_server:2.4.69:*:*:*:*:*:*:*"},
		{ID{PartApplication, "mariadb", "mariadb"}, "10.11.20", "cpe:2.3:a:mariadb:mariadb:10.11.20:*:*:*:*:*:*:*"},
		{ID{PartApplication, "f5", "nginx"}, "1.27.5", "cpe:2.3:a:f5:nginx:1.27.5:*:*:*:*:*:*:*"},
		{ID{PartApplication, "coredns.io", "coredns"}, "v1.12.0", "cpe:2.3:a:coredns.io:coredns:1.12.0:*:*:*:*:*:*:*"},
		{ID{PartApplication, "squid-cache", "squid"}, "6.13", "cpe:2.3:a:squid-cache:squid:6.13:*:*:*:*:*:*:*"},
		{ID{PartApplication, "eclipse", "jetty"}, "9.4.58.v20250814", "cpe:2.3:a:eclipse:jetty:9.4.58:*:*:*:*:*:*:*"},
		{ID{PartApplication, "oracle", "mysql"}, "8.0.46-0ubuntu0.22.04.1", "cpe:2.3:a:oracle:mysql:8.0.46:*:*:*:*:*:*:*"},
		{ID{PartApplication, "example", "thing"}, "2.0.0-rc.1", "cpe:2.3:a:example:thing:2.0.0:rc1:*:*:*:*:*:*"},
		{ID{PartApplication, "example", "thing"}, "Nightly Build", "cpe:2.3:a:example:thing:nightly_build:*:*:*:*:*:*:*"},
		{ID{PartApplication, "example", "thing"}, "-", "cpe:2.3:a:example:thing:*:*:*:*:*:*:*:*"},
	}
	for _, c := range cases {
		if got := ForRelease(c.id, c.version).String(); got != c.want {
			t.Errorf("ForRelease(%s, %q) = %s, want %s", c.id, c.version, got, c.want)
		}
	}
}

// TestNamesFromUntrustedTextStayWellFormed checks that whatever a service
// claims as its version, the name keeps eleven components, quotes its
// punctuation and holds no control character.
func TestNamesFromUntrustedTextStayWellFormed(t *testing.T) {
	hostile := []string{
		"1.0:*:*:injected",
		"1.0\x1b[31m\r\n",
		"é1.0",
		`a\b*c?d`,
		strings.Repeat("9", 500),
		"1.0 (Ubuntu) + extras/and:more",
		"\x00",
	}
	for _, version := range hostile {
		name := NewName(idOpenSSH, version, version).String()
		parsed, err := Parse(name)
		if err != nil {
			t.Errorf("name built from %q does not parse: %s: %v", version, name, err)
			continue
		}
		if parsed.ID != idOpenSSH {
			t.Errorf("name built from %q changed the product: %s", version, name)
		}
		for _, r := range name {
			if r < 0x20 || r > 0x7e {
				t.Errorf("name built from %q holds the character %q", version, r)
			}
		}
		if len(name) > len(Prefix)+componentCount*(2*maxValueLen+1) {
			t.Errorf("name built from %q is %d characters long", version, len(name))
		}
	}
	if got := NewName(idOpenSSH, "1.0:*", "").String(); got != `cpe:2.3:a:openbsd:openssh:1.0\:\*:*:*:*:*:*:*:*` {
		t.Errorf("punctuation must be quoted: %s", got)
	}
}

// TestParse checks reading full and shortened names.
func TestParse(t *testing.T) {
	full, err := Parse("cpe:2.3:a:OpenBSD:openssh:9.6:p1:*:*:*:*:*:*")
	if err != nil {
		t.Fatal(err)
	}
	if full.ID != idOpenSSH || full.Version != "9.6" || full.Update != "p1" {
		t.Errorf("Parse = %+v", full)
	}
	short, err := Parse("cpe:2.3:a:openbsd:openssh")
	if err != nil {
		t.Fatal(err)
	}
	if short.String() != "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*" {
		t.Errorf("a shortened name must read its missing components as any: %s", short)
	}
	quoted, err := Parse(`cpe:2.3:a:example:c\+\+_lib:1.0\:2:*:*:*:*:*:*:*`)
	if err != nil || quoted.Product != `c\+\+_lib` || quoted.Version != `1.0\:2` {
		t.Errorf("quoted punctuation must be kept: %+v, %v", quoted, err)
	}
	for _, bad := range []string{
		"", "openssh", "cpe:/a:openbsd:openssh:9.6", "cpe:2.3:a:openbsd", "cpe:2.3:x:openbsd:openssh",
		"cpe:2.3:a:*:openssh", "cpe:2.3:a:openbsd:-", "cpe:2.3:a:open bsd:openssh", `cpe:2.3:a:openbsd:openssh\`,
		"cpe:2.3:a:openbsd:openssh:1:2:3:4:5:6:7:8:9",
	} {
		if n, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) = %s, want an error", bad, n)
		}
	}
}

// TestParseID checks the "part:vendor:product" form used in the table.
func TestParseID(t *testing.T) {
	if id, err := ParseID("a:openbsd:openssh"); err != nil || id != idOpenSSH || id.String() != "a:openbsd:openssh" {
		t.Errorf("ParseID = %+v, %v", id, err)
	}
	for _, bad := range []string{"", "openssh", "a:openbsd", "x:openbsd:openssh", "a::openssh", "a:OpenBSD:openssh", "a:open bsd:openssh", "a:*:openssh", "a:openbsd:openssh:9.6", "a:" + strings.Repeat("v", maxValueLen+1) + ":p"} {
		if id, err := ParseID(bad); err == nil {
			t.Errorf("ParseID(%q) = %s, want an error", bad, id)
		}
	}
}

// TestSplitVersion checks how a stated version divides into the numbers
// and the suffix.
func TestSplitVersion(t *testing.T) {
	cases := []struct{ in, numbers, suffix, update string }{
		{"9.6p1", "9.6", "p1", "p1"},
		{"2.4.69", "2.4.69", "", ""},
		{"1.0.2k", "1.0.2", "k", "k"},
		{"2.0.0-beta.3", "2.0.0", "beta3", "beta3"},
		{"9.4.58.v20250814", "9.4.58", "v20250814", ""},
		{"8.0.46-0ubuntu0.22.04.1", "8.0.46", "0ubuntu022041", ""},
		{"1.2.", "1.2", "", ""},
		{"V3", "3", "", ""},
		{"version", "", "version", "version"},
		{"", "", "", ""},
	}
	for _, c := range cases {
		got := SplitVersion(c.in)
		if got.Numbers != c.numbers || got.Suffix != c.suffix || got.Update() != c.update {
			t.Errorf("SplitVersion(%q) = %q %q update %q, want %q %q update %q", c.in, got.Numbers, got.Suffix, got.Update(), c.numbers, c.suffix, c.update)
		}
	}
}

// TestLimits checks the edition and build components read from a name.
func TestLimits(t *testing.T) {
	cases := []struct {
		name string
		want []string
	}{
		{"cpe:2.3:a:example:thing:1.0:*:*:*:*:*:*:*", nil},
		{"cpe:2.3:a:example:thing", nil},
		{"cpe:2.3:a:example:thing:*:*:*:*:enterprise:*:*:*", []string{"enterprise"}},
		{"cpe:2.3:a:example:thing:*:*:*:*:*:node.js:*:*", []string{"node.js"}},
		{"cpe:2.3:a:example:thing:*:*:win32:*:*:*:x64:*", []string{"win32", "x64"}},
		// A hyphen says the component has no value, which limits nothing.
		{"cpe:2.3:a:example:thing:*:*:*:*:-:*:*:*", nil},
		// The language and the last component are not limits.
		{"cpe:2.3:a:example:thing:*:*:*:en:*:*:*:other", nil},
		{"cpe:2.3:a:example:thing:*:*:same:*:same:*:*:*", []string{"same"}},
		{`cpe:2.3:a:example:thing:*:*:*:*:*:c\+\+:*:*`, []string{"c++"}},
	}
	for _, c := range cases {
		name, err := Parse(c.name)
		if err != nil {
			t.Errorf("Parse(%s): %v", c.name, err)
			continue
		}
		if got := name.Limits(); !slices.Equal(got, c.want) {
			t.Errorf("Limits(%s) = %v, want %v", c.name, got, c.want)
		}
	}
}
