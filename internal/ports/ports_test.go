package ports

import (
	"slices"
	"strings"
	"testing"
)

func TestNamedSetSizes(t *testing.T) {
	if got := len(Top100()); got != top100Size {
		t.Fatalf("top100 has %d ports, want %d", got, top100Size)
	}
	if got := len(Top1000()); got != top1000Size {
		t.Fatalf("top1000 has %d ports, want %d", got, top1000Size)
	}
}

func TestTop100EntriesAreUniqueAndJustified(t *testing.T) {
	seen := make(map[int]bool)
	for _, kp := range top100Ports {
		if seen[kp.Port] {
			t.Errorf("port %d listed twice in top100", kp.Port)
		}
		seen[kp.Port] = true
		if kp.Reason == "" {
			t.Errorf("port %d has no reason", kp.Port)
		}
	}
	for _, kp := range top1000Extra {
		if kp.Reason == "" {
			t.Errorf("extra port %d has no reason", kp.Port)
		}
	}
}

func TestTop1000ContainsTop100(t *testing.T) {
	big := Top1000()
	for _, p := range Top100() {
		if _, found := slices.BinarySearch(big, p); !found {
			t.Errorf("top1000 lacks top100 port %d", p)
		}
	}
}

func TestParse(t *testing.T) {
	cases := []struct {
		expr string
		want []int
	}{
		{"22", []int{22}},
		{"80,22,80", []int{22, 80}},
		{"8000-8003", []int{8000, 8001, 8002, 8003}},
		{" 443 , 1-2 ", []int{1, 2, 443}},
	}
	for _, c := range cases {
		got, err := Parse(c.expr)
		if err != nil {
			t.Fatalf("Parse(%q): %v", c.expr, err)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("Parse(%q) = %v, want %v", c.expr, got, c.want)
		}
	}
}

func TestParseNamedAndMixed(t *testing.T) {
	got, err := Parse("top100,65000")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != top100Size+1 || got[len(got)-1] != 65000 {
		t.Errorf("unexpected mixed set: %d ports, last %d", len(got), got[len(got)-1])
	}
	all, err := Parse("all")
	if err != nil || len(all) != MaxPort {
		t.Errorf("all = %d ports, err %v", len(all), err)
	}
}

func TestParseErrors(t *testing.T) {
	for _, expr := range []string{"", "0", "65536", "abc", "90-80", "1-x", ","} {
		if _, err := Parse(expr); err == nil {
			t.Errorf("Parse(%q) should fail", expr)
		}
	}
}

// TestAnErrorQuotesTheItemAsTyped checks that a message about a port item
// repeats the item as the user typed it: whole, with its prefix and both
// ends of a range, and in the capitals it was given. Capitals do not matter
// for what an item means, so it is read in lower case; the message is not.
func TestAnErrorQuotesTheItemAsTyped(t *testing.T) {
	for expr, typed := range map[string]string{
		"80,Abc":       "Abc",
		" U:53 ":       "U:53",
		"S:9":          "S:9",
		"TopX":         "TopX",
		"TOP70000":     "TOP70000",
		"22, T:90-80 ": "T:90-80",
		"1-X":          "1-X",
		"T:Http":       "T:Http",
	} {
		_, err := Parse(expr)
		if err == nil {
			t.Errorf("Parse(%q) should fail", expr)
			continue
		}
		if !strings.Contains(err.Error(), `"`+typed+`"`) {
			t.Errorf("Parse(%q) failed with %q, which does not quote the item as typed, %q", expr, err, typed)
		}
	}
}

func TestRankIsAPermutationOfTop100(t *testing.T) {
	if len(top100Rank) != top100Size {
		t.Fatalf("rank lists %d ports, want %d", len(top100Rank), top100Size)
	}
	ranked := slices.Clone(top100Rank)
	slices.Sort(ranked)
	if !slices.Equal(ranked, Top100()) {
		for _, p := range Top100() {
			if !slices.Contains(top100Rank, p) {
				t.Errorf("rank lacks top100 port %d", p)
			}
		}
		for _, p := range top100Rank {
			if _, found := slices.BinarySearch(Top100(), p); !found {
				t.Errorf("rank holds %d, which is not a top100 port", p)
			}
		}
		t.Fatal("the rank must hold each top100 port exactly once")
	}
}

func TestTopAgreesWithTheNamedSets(t *testing.T) {
	if !slices.Equal(Top(top100Size), Top100()) {
		t.Error("Top(100) differs from the top100 set")
	}
	if !slices.Equal(Top(top1000Size), Top1000()) {
		t.Error("Top(1000) differs from the top1000 set")
	}
	if got := Top(3); !slices.Equal(got, []int{22, 80, 443}) {
		t.Errorf("Top(3) = %v, want the web and SSH", got)
	}
	if got := len(Top(MaxPort + 5)); got != MaxPort {
		t.Errorf("Top beyond the last port gave %d ports, want %d", got, MaxPort)
	}
	if Top(0) != nil {
		t.Error("Top(0) should be empty")
	}
	if got := len(Top(5000)); got != 5000 {
		t.Errorf("Top(5000) gave %d ports", got)
	}
}

func TestParseOpenRangesSetsAndPrefixes(t *testing.T) {
	cases := []struct {
		expr      string
		wantCount int
		first     int
		last      int
	}{
		{"-", MaxPort, MinPort, MaxPort},
		{"-1024", 1024, 1, 1024},
		{"65000-", 536, 65000, MaxPort},
		{"top10", 10, 21, 8443},
		{"T:22,t:80-81", 3, 22, 81},
		{"TOP100", top100Size, 21, 61616},
	}
	for _, c := range cases {
		got, err := Parse(c.expr)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.expr, err)
			continue
		}
		if len(got) != c.wantCount || got[0] != c.first || got[len(got)-1] != c.last {
			t.Errorf("Parse(%q) = %d ports from %d to %d, want %d from %d to %d",
				c.expr, len(got), got[0], got[len(got)-1], c.wantCount, c.first, c.last)
		}
	}
	for _, expr := range []string{"U:53", "s:9", "top0", "top70000", "topx", "5-4", "T:"} {
		if _, err := Parse(expr); err == nil {
			t.Errorf("Parse(%q) should fail", expr)
		}
	}
}

func TestExclude(t *testing.T) {
	got := Exclude([]int{22, 80, 443, 8080}, []int{80, 9999})
	if !slices.Equal(got, []int{22, 443, 8080}) {
		t.Errorf("Exclude = %v", got)
	}
}
