package targets

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// names is the fake resolver's table for these tests: one name with both
// families and one with IPv4 only.
var names = fakeResolver{
	"localhost": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
	"v4only":    {netip.MustParseAddr("127.0.0.9")},
}

// familyResolver answers like names, but only with addresses of the
// network asked for, as a real resolver does.
type familyResolver struct{}

func (familyResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	all, err := names.LookupNetIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range all {
		if network == networkAny || (network == networkIPv4) == a.Is4() {
			out = append(out, a)
		}
	}
	return out, nil
}

func TestFamilyRestrictsNamesAndRefusesLiterals(t *testing.T) {
	ctx := context.Background()
	v6 := Parser{Resolver: familyResolver{}, Family: FamilyIPv6}
	got, err := v6.Parse(ctx, []string{"localhost", "::2"})
	if err != nil || !equal(addrs(got), []string{"::1", "::2"}) {
		t.Errorf("IPv6 only = %v, %v", addrs(got), err)
	}
	for _, expr := range []string{"127.0.0.1", "127.0.0.0/30", "127.0.0.1-3", "v4only"} {
		if _, err := v6.Parse(ctx, []string{expr}); err == nil {
			t.Errorf("%q should be refused when only IPv6 is asked for", expr)
		}
	}
	v4 := Parser{Resolver: familyResolver{}, Family: FamilyIPv4}
	got, err = v4.Parse(ctx, []string{"localhost"})
	if err != nil || !equal(addrs(got), []string{"127.0.0.1"}) {
		t.Errorf("IPv4 only = %v, %v", addrs(got), err)
	}
	if _, err := v4.Parse(ctx, []string{"::1"}); err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Errorf("an IPv6 literal under IPv4 only gave %v", err)
	}
}

func TestExclusions(t *testing.T) {
	ctx := context.Background()
	p := Parser{Resolver: familyResolver{}}
	ex, err := p.ParseExclusions(ctx, []string{"127.0.0.2,127.0.0.4-5", "127.0.0.8/31", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	p.Exclude = ex
	e, err := p.Expand(ctx, []string{"127.0.0.1-10", "::1", "::2"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"127.0.0.3", "127.0.0.6", "127.0.0.7", "127.0.0.10", "::2"}
	if !equal(addrs(e.Targets), want) {
		t.Errorf("targets = %v, want %v", addrs(e.Targets), want)
	}
	if e.Excluded != 7 {
		t.Errorf("excluded = %d, want 7", e.Excluded)
	}
}

func TestExclusionsDoNotCountTowardsTheLimit(t *testing.T) {
	ctx := context.Background()
	p := Parser{Limit: 2}
	ex, err := p.ParseExclusions(ctx, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("a large block must be excludable whatever the limit: %v", err)
	}
	p.Exclude = ex
	got, err := p.Parse(ctx, []string{"10.1.2.3", "127.0.0.1", "10.255.255.255", "127.0.0.2"})
	if err != nil || !equal(addrs(got), []string{"127.0.0.1", "127.0.0.2"}) {
		t.Errorf("targets = %v, %v", addrs(got), err)
	}
}

func TestEverythingExcludedIsAnError(t *testing.T) {
	ctx := context.Background()
	p := Parser{}
	ex, _ := p.ParseExclusions(ctx, []string{"127.0.0.0/24"})
	p.Exclude = ex
	if _, err := p.Parse(ctx, []string{"127.0.0.1-4"}); err == nil || !strings.Contains(err.Error(), "excluded") {
		t.Errorf("err = %v, want one that says every address is excluded", err)
	}
}

func TestUnresolvableExclusionStopsTheScan(t *testing.T) {
	p := Parser{Resolver: familyResolver{}}
	if _, err := p.ParseExclusions(context.Background(), []string{"nosuchhost.invalid"}); err == nil {
		t.Error("an exclusion that cannot be resolved must be an error, never skipped")
	}
	if _, err := p.ParseExclusions(context.Background(), []string{"127.0.0.9-1"}); err == nil {
		t.Error("a malformed exclusion must be an error")
	}
}

func TestMergeSpansJoinsOverlapsAndNeighbours(t *testing.T) {
	p := Parser{}
	ex, err := p.ParseExclusions(context.Background(), []string{"127.0.0.5-9", "127.0.0.1-3", "127.0.0.4", "127.0.0.8-20", "::1", "127.0.0.30"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.spans) != 3 {
		t.Fatalf("spans = %+v, want the IPv4 run joined into one, the lone IPv4 address and the IPv6 address", ex.spans)
	}
	for addr, want := range map[string]bool{
		"127.0.0.0": false, "127.0.0.1": true, "127.0.0.20": true, "127.0.0.21": false,
		"127.0.0.30": true, "::1": true, "::2": false, "::ffff:127.0.0.7": true,
	} {
		if got := ex.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Contains(%s) = %v, want %v", addr, got, want)
		}
	}
	var none *Exclusions
	if none.Contains(netip.MustParseAddr("127.0.0.1")) || !none.Empty() {
		t.Error("a nil set excludes nothing")
	}
}

func TestMappedBlockIsReadAsIPv4(t *testing.T) {
	got, err := parse(t, 0, "::ffff:127.0.0.4/127")
	if err != nil || !equal(addrs(got), []string{"127.0.0.4", "127.0.0.5"}) {
		t.Errorf("mapped block = %v, %v", addrs(got), err)
	}
	got, err = parse(t, 0, "::ffff:0:0/95")
	if err == nil {
		t.Errorf("a block wider than the mapped range is IPv6 and far past the limit, got %d targets", len(got))
	}
}

func TestReadList(t *testing.T) {
	in := "# lab hosts\n127.0.0.1, 127.0.0.2\t127.0.0.8/30\r\n\n  localhost   # the box itself\n::1-3\n"
	got, err := ReadList(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"127.0.0.1", "127.0.0.2", "127.0.0.8/30", "localhost", "::1-3"}
	if !equal(got, want) {
		t.Errorf("list = %q, want %q", got, want)
	}
	if got, err := ReadList(strings.NewReader("")); err != nil || len(got) != 0 {
		t.Errorf("empty file = %q, %v", got, err)
	}
}

func TestReadListRefusesAFileThatIsNotAList(t *testing.T) {
	if _, err := ReadList(strings.NewReader("127.0.0.1\n\x7fELF\x02\x01\x1b[2J\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("err = %v, want the line of the unprintable bytes", err)
	}
	if _, err := ReadList(strings.NewReader(strings.Repeat("a", maxListLine+1))); err == nil {
		t.Error("an over-long line should be an error")
	}
	if _, err := ReadList(failingReader{}); err == nil {
		t.Error("a read failure should be an error")
	}
}

// failingReader fails every read.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
