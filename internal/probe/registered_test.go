package probe

import (
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

func TestRegisteredFindsIANAAndVendorNames(t *testing.T) {
	cases := map[int]string{
		22:    "ssh",
		25:    "smtp",
		443:   "https",
		465:   "submissions",
		3306:  "mysql",
		5432:  "postgresql",
		6000:  "x11",
		6063:  "x11",
		6667:  "ircu",
		9200:  "elasticsearch",
		9092:  "kafka",
		15672: "rabbitmq-management",
		27017: "mongodb",
		27018: "mongodb-shard",
	}
	for port, want := range cases {
		got, ok := Registered(port)
		if !ok || got.Name != want {
			t.Errorf("Registered(%d) = %+v, %v; want %s", port, got, ok, want)
		}
	}
	if got, _ := Registered(22); got.Source != RegistryIANA {
		t.Errorf("port 22 source = %q", got.Source)
	}
	if got, _ := Registered(9200); got.Source != docElasticsearch {
		t.Errorf("port 9200 source = %q", got.Source)
	}
}

func TestRegisteredRefusesWhatNobodyNames(t *testing.T) {
	// 4 is unassigned in the registry; the others are outside the TCP range.
	for _, port := range []int{-1, 0, 4, 65536, 1 << 20} {
		if got, ok := Registered(port); ok {
			t.Errorf("Registered(%d) = %+v, want nothing", port, got)
		}
	}
}

// TestRegistryDataIsSafeAndWhole checks every name the registry can hand
// to a report: a short run of visible ASCII with no white space.
func TestRegistryDataIsSafeAndWhole(t *testing.T) {
	const (
		minimumAssignments = 5000
		maxNameBytes       = 40
	)
	r := loadRegistry()
	if len(r.single) < minimumAssignments {
		t.Fatalf("only %d single-port assignments loaded", len(r.single))
	}
	if len(r.ranges) == 0 {
		t.Error("no port ranges loaded")
	}
	check := func(port int, name string) {
		if !safetext.Token(name, maxNameBytes, "") {
			t.Errorf("port %d has unsafe name %q", port, name)
		}
	}
	for port, name := range r.single {
		check(port, name)
	}
	for _, rng := range r.ranges {
		check(rng.first, rng.name)
		if rng.first >= rng.last {
			t.Errorf("range %d-%d is not a range", rng.first, rng.last)
		}
	}
	if !strings.Contains(ianaTCPData, RegistryIANA) || !strings.Contains(ianaTCPData, "CC0") {
		t.Error("the data file must cite its source and its licence")
	}
}

func TestVendorDefaultsAreCitedAndUnique(t *testing.T) {
	seen := make(map[int]bool)
	previous := 0
	for _, v := range vendorDefaults {
		if v.Port <= previous {
			t.Errorf("port %d is out of order or repeated", v.Port)
		}
		previous = v.Port
		if seen[v.Port] || v.Port < minPort || v.Port > maxPort {
			t.Errorf("bad vendor port %d", v.Port)
		}
		seen[v.Port] = true
		if !strings.HasPrefix(v.Source, "https://") || !safetext.Token(v.Name, 40, "") {
			t.Errorf("vendor default %+v needs an https source and a plain name", v)
		}
	}
}

func TestRegistryAddIgnoresMalformedLines(t *testing.T) {
	r := &registry{single: make(map[int]string)}
	for _, bad := range []string{"", "x", "0", "65536", "70000-70001", "10-5", "5-x", "-5"} {
		r.add(bad, "name")
	}
	if len(r.single) != 0 || len(r.ranges) != 0 {
		t.Errorf("malformed lines were kept: %+v", r)
	}
	r.add("10", "a")
	r.add("20-30", "b")
	if r.single[10] != "a" || len(r.ranges) != 1 || r.ranges[0].last != 30 {
		t.Errorf("valid lines were not kept: %+v", r)
	}
}
