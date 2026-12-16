package targets

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// fakeResolver answers from a fixed table so tests never touch DNS.
type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if addrs, ok := f[host]; ok {
		return addrs, nil
	}
	return nil, errors.New("not found")
}

func parse(t *testing.T, limit int, exprs ...string) ([]Target, error) {
	t.Helper()
	p := Parser{Limit: limit, Resolver: fakeResolver{
		"localhost": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
	}}
	return p.Parse(context.Background(), exprs)
}

func addrs(ts []Target) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Addr.String()
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestParseForms(t *testing.T) {
	cases := []struct {
		expr string
		want []string
	}{
		{"127.0.0.1", []string{"127.0.0.1"}},
		{"::1", []string{"::1"}},
		{"127.0.0.1-3", []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}},
		{"127.0.0.254-127.0.1.1", []string{"127.0.0.254", "127.0.0.255", "127.0.1.0", "127.0.1.1"}},
		{"127.0.0.0/30", []string{"127.0.0.0", "127.0.0.1", "127.0.0.2", "127.0.0.3"}},
		{"127.0.0.5/30", []string{"127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7"}},
		{"::1/127", []string{"::", "::1"}},
		{"localhost", []string{"127.0.0.1", "::1"}},
		{"127.0.0.1,127.0.0.1-2", []string{"127.0.0.1", "127.0.0.2"}},
		{"::ffff:127.0.0.1", []string{"127.0.0.1"}},
		{"::1-3", []string{"::1", "::2", "::3"}},
		{"::fe-101", []string{"::fe", "::ff", "::100", "::101"}},
		{"::1:fffe-::2:0", []string{"::1:fffe", "::1:ffff", "::2:0"}},
	}
	for _, c := range cases {
		got, err := parse(t, 0, c.expr)
		if err != nil {
			t.Fatalf("%q: %v", c.expr, err)
		}
		if !equal(addrs(got), c.want) {
			t.Errorf("%q = %v, want %v", c.expr, addrs(got), c.want)
		}
	}
}

func TestHostNameKeepsName(t *testing.T) {
	got, err := parse(t, 0, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Name != "localhost" {
		t.Errorf("name = %q", got[0].Name)
	}
}

func TestLimit(t *testing.T) {
	if _, err := parse(t, 0, "10.0.0.0/15"); !errors.Is(err, ErrTooMany) {
		t.Errorf("/15 should exceed the default limit, got %v", err)
	}
	if got, err := parse(t, 0, "10.0.0.0/16"); err != nil || len(got) != MaxAddresses {
		t.Errorf("/16 should fit exactly, got %d, %v", len(got), err)
	}
	if _, err := parse(t, 3, "127.0.0.1-4"); !errors.Is(err, ErrTooMany) {
		t.Errorf("range should exceed a limit of 3, got %v", err)
	}
	if _, err := parse(t, 0, "2001:db8::/64"); !errors.Is(err, ErrTooMany) {
		t.Errorf("IPv6 /64 should exceed the limit, got %v", err)
	}
	if _, err := parse(t, 0, "::1-::1:1"); !errors.Is(err, ErrTooMany) {
		t.Errorf("IPv6 range of 65,537 addresses should exceed the limit, got %v", err)
	}
	if _, err := parse(t, 2, "127.0.0.1", "127.0.0.2", "127.0.0.3"); !errors.Is(err, ErrTooMany) {
		t.Errorf("three addresses should exceed a limit of 2, got %v", err)
	}
}

func TestParseErrors(t *testing.T) {
	for _, expr := range []string{"127.0.0.5-2", "127.0.0.1-300", "::5-2", "::1-10000", "::1-g", "127.0.0.1-::2", "::1-127.0.0.2", "127.0.0.1/33", "nosuchhost.invalid", ""} {
		if _, err := parse(t, 0, expr); err == nil {
			t.Errorf("%q should fail", expr)
		}
	}
}
