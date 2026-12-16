package vuln

import "testing"

// matches runs one statement against a stated version.
func matches(c Criterion, version string) bool {
	parsed, ok := ParseVersion(version)
	return c.Matches(version, parsed, ok)
}

// TestRangeBounds applies each kind of bound with real version strings.
func TestRangeBounds(t *testing.T) {
	cases := []struct {
		name    string
		c       Criterion
		version string
		want    bool
	}{
		{"inside start-including and end-excluding", Criterion{StartIncluding: "8.5", EndExcluding: "9.8"}, "9.6p1", true},
		{"at the including start", Criterion{StartIncluding: "8.5", EndExcluding: "9.8"}, "8.5p1", true},
		{"below the start", Criterion{StartIncluding: "8.5", EndExcluding: "9.8"}, "8.4p1", false},
		{"at the excluding end", Criterion{StartIncluding: "8.5", EndExcluding: "9.8"}, "9.8p1", false},
		{"above the end", Criterion{StartIncluding: "8.5", EndExcluding: "9.8"}, "10.0", false},
		{"at the including end", Criterion{EndIncluding: "2.4.69"}, "2.4.69", true},
		{"past the including end", Criterion{EndIncluding: "2.4.69"}, "2.4.70", false},
		{"at the excluding start", Criterion{StartExcluding: "10.11.19", EndIncluding: "10.11.20"}, "10.11.19", false},
		{"after the excluding start", Criterion{StartExcluding: "10.11.19", EndIncluding: "10.11.20"}, "10.11.20", true},
		{"three numbers against two", Criterion{StartIncluding: "1.27", EndExcluding: "1.27.6"}, "1.27.5", true},
		{"bound with a patch level", Criterion{EndIncluding: "4.3p2"}, "4.3p2", true},
		{"version past a patch-level bound", Criterion{EndIncluding: "4.3p2"}, "4.3p3", false},
		{"version with no number", Criterion{EndExcluding: "9.8"}, "unknown", false},
		{"bound that is not a version", Criterion{EndExcluding: "latest"}, "1.0", false},
		{"pre-release below a fixed release", Criterion{EndExcluding: "2.0.0"}, "2.0.0rc1", true},
	}
	for _, c := range cases {
		if got := matches(c.c, c.version); got != c.want {
			t.Errorf("%s: %+v against %q = %v, want %v", c.name, c.c, c.version, got, c.want)
		}
	}
}

// TestNamedRelease applies statements that name one release.
func TestNamedRelease(t *testing.T) {
	cases := []struct {
		name    string
		c       Criterion
		version string
		want    bool
	}{
		{"any update of the release", Criterion{Version: "6.4"}, "6.4p1", true},
		{"any update, plain release", Criterion{Version: "6.4"}, "6.4", true},
		{"another release", Criterion{Version: "6.4"}, "6.5", false},
		{"named update", Criterion{Version: "9.3", Update: "p1"}, "9.3p1", true},
		{"named update, other update", Criterion{Version: "9.3", Update: "p1"}, "9.3p2", false},
		{"named update, no update stated", Criterion{Version: "9.3", Update: "p1"}, "9.3", false},
		{"no update", Criterion{Version: "9.3", Update: "-"}, "9.3", true},
		{"no update, update stated", Criterion{Version: "9.3", Update: "-"}, "9.3p1", false},
		{"trailing zero", Criterion{Version: "2.4.0"}, "2.4", true},
		{"letter release", Criterion{Version: "1.0.2k"}, "1.0.2k", true},
		{"letter release, other letter", Criterion{Version: "1.0.2k"}, "1.0.2j", false},
		{"update spelt with punctuation", Criterion{Version: "2.0.0", Update: "rc1"}, "2.0.0-rc.1", true},
		{"not applicable version", Criterion{Version: "-"}, "1.0", false},
		{"every release", Criterion{}, "1.0", true},
		{"every release, no version stated", Criterion{}, "", false},
		{"word version, same word", Criterion{Version: "nightly"}, "Nightly", true},
		{"word version, other word", Criterion{Version: "nightly"}, "stable", false},
	}
	for _, c := range cases {
		if got := matches(c.c, c.version); got != c.want {
			t.Errorf("%s: %+v against %q = %v, want %v", c.name, c.c, c.version, got, c.want)
		}
	}
}
