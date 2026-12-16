package scan

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"

	"github.com/cortextrace/raadmap/internal/realnet"
)

// Limits on reverse lookups.
const (
	// reverseWorkers is how many lookups run at once.
	reverseWorkers = 8
	// maxReverseNames is how many names are kept for one address.
	maxReverseNames = 8
	// maxNameLength is the longest host name the DNS allows (RFC 1035
	// section 2.3.4).
	maxNameLength = 253
	// reverseGiveUp is how many lookups in a row may time out before the
	// resolver is taken to be unreachable and lookups stop, so a dead
	// resolver cannot add its timeout to every address of a large scan.
	reverseGiveUp = 5
)

// ReverseResolver finds the names an address resolves back to.
// net.DefaultResolver satisfies it; tests supply a fake.
type ReverseResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// systemReverse is the system's resolver, which a scan asks when it was
// given no other.
//
// This is the real network. A test may ask it about a loopback address
// only (see internal/realnet); a test of another address gives the scanner
// a scripted resolver.
type systemReverse struct{}

// LookupAddr implements ReverseResolver.
func (systemReverse) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	realnet.MayReachText("scan: the system's resolver", addr)
	return net.DefaultResolver.LookupAddr(ctx, addr)
}

// reverser runs the reverse lookups of a scan in the background.
type reverser struct {
	r     *run
	queue *workQueue[*hostState]
	wait  func()
	// timeouts counts lookups that timed out in a row; off is set once
	// lookups have been given up.
	timeouts atomic.Int32
	off      atomic.Bool
}

// newReverser starts the lookup workers.
func newReverser(r *run) *reverser {
	v := &reverser{r: r, queue: newWorkQueue[*hostState]()}
	v.wait = v.queue.serve(reverseWorkers, v.lookup)
	return v
}

// request queues a lookup for the host, once.
func (v *reverser) request(h *hostState) {
	if h.claimLookup() {
		v.queue.push(func(bool) *hostState { return h })
	}
}

// finish waits for the queued lookups.
func (v *reverser) finish() {
	v.queue.close()
	v.wait()
}

// lookup resolves one host's address back to its names.
func (v *reverser) lookup(h *hostState) {
	if v.off.Load() || v.r.ctx.Err() != nil {
		return
	}
	cfg := v.r.s.cfg
	ctx, cancel := context.WithTimeout(v.r.ctx, cfg.ReverseTimeout)
	defer cancel()
	names, err := cfg.Resolver.LookupAddr(ctx, h.target.Addr.WithZone("").String())
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		if v.timeouts.Add(1) >= reverseGiveUp && !v.off.Swap(true) {
			v.r.s.logf(LogInfo, "Reverse name lookups stopped: the resolver did not answer %d times in a row", reverseGiveUp)
		}
		return
	}
	v.timeouts.Store(0)
	if err != nil {
		return
	}
	h.setNames(cleanNames(names))
}

// cleanNames keeps the names that are well-formed host names, without the
// trailing dot and without repeats, up to maxReverseNames. A name comes
// from whoever controls the address's reverse zone, so it is untrusted:
// anything outside the letters, digits, hyphen, underscore and dot of a
// host name is refused rather than shown.
func cleanNames(names []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, name := range names {
		name = strings.TrimSuffix(name, ".")
		if !isHostName(name) || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if len(out) == maxReverseNames {
			break
		}
	}
	return out
}

// isHostName reports whether name is made only of the characters a host
// name may hold and is no longer than the DNS allows.
func isHostName(name string) bool {
	if name == "" || len(name) > maxNameLength {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}
