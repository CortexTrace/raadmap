// Package targets turns the operator's target expressions into a list of
// addresses to scan.
//
// Accepted forms, separated by commas or given as separate arguments:
//
//   - a host name, resolved to every address it has (example: localhost)
//   - a single IPv4 or IPv6 address (127.0.0.1, ::1)
//   - an IPv4 range on the last octet (127.0.0.1-5)
//   - a full IPv4 range (127.0.0.1-127.0.0.9)
//   - an IPv6 range on the last 16-bit group, in hexadecimal (::1-a)
//   - a full IPv6 range (::1-::9)
//   - a CIDR block in either family (127.0.0.0/30, ::1/128)
//
// An expression that is none of the others is taken for a host name. One
// that cannot be a host name is refused before any resolver is asked about
// it (see checkHostName).
//
// Expansion stops with an error once it would pass MaxAddresses, so a typing
// slip such as /8 instead of /28 never turns into a scan of millions of hosts.
//
// A Parser can also be told to keep to one address family (Family) and never
// to return certain addresses (Exclude); ReadList reads expressions from a
// file.
package targets

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/realnet"
)

// MaxAddresses is the default ceiling on how many addresses one invocation
// may expand to. It equals one IPv4 /16.
const MaxAddresses = 65536

// ErrTooMany is returned when the expressions expand past the limit.
var ErrTooMany = errors.New("target expansion exceeds the address limit")

// Family restricts a scan to one address family.
type Family int

// Address families.
const (
	// FamilyAny uses both IPv4 and IPv6.
	FamilyAny Family = iota
	// FamilyIPv4 uses IPv4 only.
	FamilyIPv4
	// FamilyIPv6 uses IPv6 only.
	FamilyIPv6
)

// Networks a host name is looked up in, one per family.
const (
	networkAny  = "ip"
	networkIPv4 = "ip4"
	networkIPv6 = "ip6"
)

// network is the lookup network for the family.
func (f Family) network() string {
	switch f {
	case FamilyIPv4:
		return networkIPv4
	case FamilyIPv6:
		return networkIPv6
	default:
		return networkAny
	}
}

// String names the family for a message.
func (f Family) String() string {
	switch f {
	case FamilyIPv4:
		return "IPv4"
	case FamilyIPv6:
		return "IPv6"
	default:
		return "IPv4 and IPv6"
	}
}

// allows reports whether an address belongs to the family.
func (f Family) allows(a netip.Addr) bool {
	switch f {
	case FamilyIPv4:
		return a.Is4()
	case FamilyIPv6:
		return a.Is6()
	default:
		return true
	}
}

// Target is one address to scan, with the expression or name it came from.
type Target struct {
	// Addr is the address RaadMap connects to.
	Addr netip.Addr
	// Name is the host name the operator gave, or empty for a literal address.
	Name string
}

// String renders the target as "name (addr)" or just the address.
func (t Target) String() string {
	if t.Name == "" {
		return t.Addr.String()
	}
	return fmt.Sprintf("%s (%s)", t.Name, t.Addr)
}

// Resolver looks up host names. net.DefaultResolver satisfies it; tests
// supply a fake.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Parser expands target expressions.
type Parser struct {
	// Limit is the maximum number of addresses; zero means MaxAddresses.
	Limit int
	// Resolver resolves host names; nil means net.DefaultResolver.
	Resolver Resolver
	// Family restricts the result to one address family: a host name is
	// resolved in that family only, and a literal address, range or block
	// of the other family is an error. The zero value allows both.
	Family Family
	// Exclude holds addresses never to return; nil excludes nothing.
	Exclude *Exclusions
}

// Expansion is the outcome of expanding target expressions.
type Expansion struct {
	// Targets are the addresses to scan, in the order first seen.
	Targets []Target
	// Excluded counts the addresses left out because Parser.Exclude holds
	// them.
	Excluded int
}

// Parse expands every expression into targets, removing exact duplicates
// while keeping the order in which they were first seen. It is an error if
// no address is left to scan.
func (p Parser) Parse(ctx context.Context, exprs []string) ([]Target, error) {
	e, err := p.Expand(ctx, exprs)
	if err != nil {
		return nil, err
	}
	return e.Targets, nil
}

// Expand is Parse that also reports how many addresses were excluded.
func (p Parser) Expand(ctx context.Context, exprs []string) (Expansion, error) {
	c := &collector{limit: p.limit(), exclude: p.Exclude, seen: make(map[netip.Addr]bool)}
	items := SplitList(exprs)
	for _, raw := range items {
		if err := p.expand(ctx, raw, c); err != nil {
			return Expansion{}, err
		}
	}
	switch {
	case len(items) == 0:
		return Expansion{}, errors.New("no targets given")
	case len(c.out) == 0:
		return Expansion{}, fmt.Errorf("no targets left to scan: all %d address(es) given are excluded", c.excluded)
	}
	return Expansion{Targets: c.out, Excluded: c.excluded}, nil
}

// limit is the ceiling in force.
func (p Parser) limit() int {
	if p.Limit <= 0 {
		return MaxAddresses
	}
	return p.Limit
}

// collector gathers the targets of one expansion.
type collector struct {
	limit    int
	exclude  *Exclusions
	seen     map[netip.Addr]bool
	out      []Target
	excluded int
}

// remaining is how many more addresses fit under the limit.
func (c *collector) remaining() int {
	return c.limit - len(c.out)
}

// add keeps a target unless it is a repeat or excluded, and fails once the
// limit is passed.
func (c *collector) add(t Target) error {
	if c.seen[t.Addr] {
		return nil
	}
	c.seen[t.Addr] = true
	if c.exclude.Contains(t.Addr) {
		c.excluded++
		return nil
	}
	if len(c.out) >= c.limit {
		return fmt.Errorf("%w: more than %d addresses; narrow the range or raise -max-targets", ErrTooMany, c.limit)
	}
	c.out = append(c.out, t)
	return nil
}

// SplitList flattens comma-separated arguments and drops empty items.
func SplitList(exprs []string) []string {
	var items []string
	for _, e := range exprs {
		for _, part := range strings.Split(e, ",") {
			if s := strings.TrimSpace(part); s != "" {
				items = append(items, s)
			}
		}
	}
	return items
}

// expand adds the addresses of one expression: a literal address, range or
// block, or else a host name.
func (p Parser) expand(ctx context.Context, expr string, c *collector) error {
	sp, literal, err := parseSpan(expr)
	if err != nil {
		return err
	}
	if !literal {
		return p.resolve(ctx, expr, c)
	}
	if !p.Family.allows(sp.first) {
		return fmt.Errorf("%s is not an %s target, and only %s was asked for", output.EchoQuoted(expr), p.Family, p.Family)
	}
	if count := sp.count(); count.Cmp(big.NewInt(int64(c.remaining()))) > 0 {
		return fmt.Errorf("%w: %s holds %s addresses, limit left is %d", ErrTooMany, expr, count.String(), c.remaining())
	}
	for a := sp.first; ; a = a.Next() {
		if err := c.add(Target{Addr: a}); err != nil {
			return err
		}
		if a == sp.last {
			return nil
		}
	}
}

// resolve looks up a host name and adds each address it returns.
func (p Parser) resolve(ctx context.Context, name string, c *collector) error {
	addrs, err := p.lookup(ctx, name)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if err := c.add(Target{Addr: a, Name: name}); err != nil {
			return err
		}
	}
	return nil
}

// lookup resolves a host name to its addresses in the parser's family. A
// word that cannot be a host name is refused first, so no resolver is
// asked about it: the parser's own, or the system's.
func (p Parser) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	if err := checkHostName(name); err != nil {
		return nil, err
	}
	r := p.Resolver
	if r == nil {
		// The system's resolver is the real network: a test may ask it
		// about localhost only (see internal/realnet).
		realnet.MayResolve("targets: the system's resolver", name)
		r = net.DefaultResolver
	}
	addrs, err := r.LookupNetIP(ctx, p.Family.network(), name)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve %s: %w", output.EchoQuoted(name), err)
	}
	var out []netip.Addr
	for _, a := range addrs {
		if a = a.Unmap(); p.Family.allows(a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		if p.Family != FamilyAny {
			return nil, fmt.Errorf("%s has no %s address", output.EchoQuoted(name), p.Family)
		}
		return nil, fmt.Errorf("%s resolved to no addresses", output.EchoQuoted(name))
	}
	return out, nil
}
