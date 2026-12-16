package targets

import (
	"context"
	"net/netip"
	"slices"
)

// Exclusions is a set of addresses a scan must never connect to. The zero
// value and a nil pointer both exclude nothing.
type Exclusions struct {
	// spans are sorted by first address and do not overlap or touch.
	spans []span
}

// ParseExclusions reads addresses to exclude, written like targets: host
// names, addresses, ranges and CIDR blocks, separated by commas or given
// as separate items. The parser's limit does not apply, so a whole network
// can be excluded; its family does, for names only, so that a name
// excludes the same addresses it would be scanned at.
//
// A name that cannot be resolved is an error rather than being skipped: an
// exclusion that silently does nothing would let a scan reach a host the
// operator meant to protect.
func (p Parser) ParseExclusions(ctx context.Context, exprs []string) (*Exclusions, error) {
	var spans []span
	for _, expr := range SplitList(exprs) {
		sp, literal, err := parseSpan(expr)
		if err != nil {
			return nil, err
		}
		if literal {
			spans = append(spans, sp)
			continue
		}
		addrs, err := p.lookup(ctx, expr)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			spans = append(spans, span{first: a, last: a})
		}
	}
	return &Exclusions{spans: mergeSpans(spans)}, nil
}

// mergeSpans sorts spans and joins those that overlap or touch, so a
// lookup can stop at the one span that could hold an address.
func mergeSpans(spans []span) []span {
	for i := range spans {
		spans[i].first, spans[i].last = spans[i].first.WithZone(""), spans[i].last.WithZone("")
	}
	slices.SortFunc(spans, func(a, b span) int { return a.first.Compare(b.first) })
	var out []span
	for _, sp := range spans {
		if n := len(out); n > 0 && joins(out[n-1], sp) {
			if out[n-1].last.Less(sp.last) {
				out[n-1].last = sp.last
			}
			continue
		}
		out = append(out, sp)
	}
	return out
}

// joins reports whether next, which starts no earlier than prev, overlaps
// prev or begins at the address right after it.
func joins(prev, next span) bool {
	if prev.first.BitLen() != next.first.BitLen() {
		return false
	}
	if next.first.Compare(prev.last) <= 0 {
		return true
	}
	after := prev.last.Next()
	return after.IsValid() && after == next.first
}

// Contains reports whether the address is excluded.
func (e *Exclusions) Contains(a netip.Addr) bool {
	if e == nil || len(e.spans) == 0 {
		return false
	}
	a = a.Unmap().WithZone("")
	// The only span that can hold a is the last one starting at or before it.
	i, found := slices.BinarySearchFunc(e.spans, a, func(sp span, target netip.Addr) int {
		return sp.first.Compare(target)
	})
	if found {
		return true
	}
	return i > 0 && e.spans[i-1].contains(a)
}

// Empty reports whether nothing is excluded.
func (e *Exclusions) Empty() bool {
	return e == nil || len(e.spans) == 0
}
