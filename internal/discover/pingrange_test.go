package discover

import "testing"

func TestPingRange(t *testing.T) {
	cases := []struct {
		setting string
		groups  []int
		want    bool
	}{
		// The kernel's own default admits nobody.
		{"1\t0\n", []int{0, 1000}, false},
		// What most distributions set admits everybody.
		{"0\t2147483647\n", []int{1000}, true},
		{"0\t2147483647\n", []int{0}, true},
		{"100 200", []int{50, 150}, true},
		{"100 200", []int{50, 201}, false},
		{"100 200", nil, false},
	}
	for _, c := range cases {
		r, err := parsePingRange(c.setting)
		if err != nil {
			t.Errorf("%q: %v", c.setting, err)
			continue
		}
		if got := r.admits(c.groups); got != c.want {
			t.Errorf("%q admits %v = %v, want %v", c.setting, c.groups, got, c.want)
		}
	}
	if r, _ := parsePingRange("1\t0\n"); r.String() != "1 0" {
		t.Errorf("String() = %q", r.String())
	}
	for _, bad := range []string{"", "1", "1 2 3", "a b", "1 b"} {
		if _, err := parsePingRange(bad); err == nil {
			t.Errorf("%q was read as a range", bad)
		}
	}
}
