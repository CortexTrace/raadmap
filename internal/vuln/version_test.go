package vuln

import "testing"

// mustParse parses a version the test knows to be well formed.
func mustParse(t *testing.T, s string) Version {
	t.Helper()
	v, ok := ParseVersion(s)
	if !ok {
		t.Fatalf("ParseVersion(%q) failed", s)
	}
	return v
}

// TestParseVersion covers the version strings real services state.
func TestParseVersion(t *testing.T) {
	cases := []struct {
		in      string
		numbers []uint64
		suffix  string
	}{
		{"9.6p1", []uint64{9, 6}, "p1"},
		{"2.4.69", []uint64{2, 4, 69}, ""},
		{"10.11.20", []uint64{10, 11, 20}, ""},
		{"1.27.5", []uint64{1, 27, 5}, ""},
		{"2024.85", []uint64{2024, 85}, ""},
		{"v1.2.3", []uint64{1, 2, 3}, ""},
		{"9.4.58.v20250814", []uint64{9, 4, 58}, "v20250814"},
		{"8.0.46-0ubuntu0.22.04.1", []uint64{8, 0, 46}, "0ubuntu022041"},
		{"1.0.2k", []uint64{1, 0, 2}, "k"},
		{"2.0.0-rc.1", []uint64{2, 0, 0}, "rc1"},
		{" 7 ", []uint64{7}, ""},
	}
	for _, c := range cases {
		got := mustParse(t, c.in)
		if len(got.Numbers) != len(c.numbers) || got.Suffix != c.suffix {
			t.Errorf("ParseVersion(%q) = %v %q, want %v %q", c.in, got.Numbers, got.Suffix, c.numbers, c.suffix)
			continue
		}
		for i := range c.numbers {
			if got.Numbers[i] != c.numbers[i] {
				t.Errorf("ParseVersion(%q) numbers = %v, want %v", c.in, got.Numbers, c.numbers)
			}
		}
	}
}

// TestParseVersionRefuses checks that text which is not a version, or is
// built to be awkward, is refused instead of compared.
func TestParseVersionRefuses(t *testing.T) {
	long := "1"
	for i := 0; i < maxVersionLen; i++ {
		long += ".1"
	}
	for _, in := range []string{"", "unknown", "-", "p1", "99999999999999999999999.1", long, "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17"} {
		if v, ok := ParseVersion(in); ok {
			t.Errorf("ParseVersion(%q) = %v, want refusal", in, v)
		}
	}
}

// TestCompare checks exact ordering, including pre-releases and patch
// levels.
func TestCompare(t *testing.T) {
	ordered := []string{
		"1.0.0alpha1", "1.0.0beta2", "1.0.0rc1", "1.0.0rc2", "1.0.0", "1.0.0p1", "1.0.0p2", "1.0.0p10",
		"1.0.1", "1.0.2", "1.0.2a", "1.0.2k", "1.0.2zd", "1.0.10", "1.1", "2", "2.4.49", "2.4.50", "9.6", "9.6p1", "10.0",
	}
	for i := range ordered {
		for j := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := Compare(mustParse(t, ordered[i]), mustParse(t, ordered[j])); got != want {
				t.Errorf("Compare(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	if Compare(mustParse(t, "2.4"), mustParse(t, "2.4.0")) != 0 {
		t.Error("2.4 and 2.4.0 must be equal")
	}
}

// TestCompareToBound checks the rule for published bounds: a bound with
// no suffix stands for the whole release.
func TestCompareToBound(t *testing.T) {
	cases := []struct {
		observed, bound string
		want            int
	}{
		{"9.8p1", "9.8", 0},
		{"9.8", "9.8", 0},
		{"9.7p1", "9.8", -1},
		{"9.9", "9.8", 1},
		{"2.0.0rc1", "2.0.0", -1},
		{"4.3p1", "4.3p2", -1},
		{"4.3p2", "4.3p2", 0},
		{"4.3", "4.3p2", -1},
		{"4.4", "4.3p2", 1},
		{"1.0.2k", "1.0.2zd", -1},
		{"8.0.46-0ubuntu0.22.04.1", "8.0.46", 0},
	}
	for _, c := range cases {
		if got := compareToBound(mustParse(t, c.observed), mustParse(t, c.bound)); got != c.want {
			t.Errorf("compareToBound(%q, %q) = %d, want %d", c.observed, c.bound, got, c.want)
		}
	}
}
