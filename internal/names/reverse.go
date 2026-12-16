package names

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/cortextrace/raadmap/internal/realnet"
)

// ReverseResolver finds the names an address resolves back to.
// net.DefaultResolver satisfies it; tests supply a fake.
type ReverseResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// reverse asks the resolver which names ip resolves back to. A name
// comes from whoever controls the address's reverse zone, so it is
// untrusted: anything that is not a well-formed host name is refused
// rather than shown.
func (r *Resolver) reverse(ctx context.Context, ip netip.Addr) finding {
	resolver := r.DNS
	if resolver == nil {
		// The system's resolver is the real network: a test may ask it
		// about a loopback address only (see internal/realnet).
		realnet.MayReach("names: the system's resolver", ip)
		resolver = net.DefaultResolver
	}
	timeout := r.ReverseTimeout
	if timeout <= 0 {
		timeout = DefaultReverseTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	answers, err := resolver.LookupAddr(ctx, ip.WithZone("").String())
	if err != nil {
		return finding{}
	}
	var found finding
	for _, name := range answers {
		name = strings.TrimSuffix(name, ".")
		if isHostName(name) {
			found.names = distinct(found.names, name)
		}
	}
	return found
}
