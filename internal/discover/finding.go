package discover

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file turns what a sweep learned of each address into the report's
// own type, and adds what the optional lookups know.

// Finding is what a sweep learned about one address.
type Finding struct {
	// Addr is the address asked about.
	Addr netip.Addr
	// Up reports that the device answered during the sweep: an echo
	// request, a datagram, a connection attempt, the all-nodes query, or
	// address resolution itself.
	Up bool
	// Latency is the time the first answer that could be timed took; zero
	// when none could.
	Latency time.Duration
	// Neighbour is what to report of the device; nil when nothing was
	// learned of the address.
	Neighbour *output.Neighbour
	// TableUnread reports that the sweep which looked for this address
	// could not read the neighbour table, at one of its readings or at
	// all, so the address was judged by its answers alone. Whoever says
	// what an address gave no answer to must then leave the table out: it
	// is a claim about a table nobody could read. It is false for an
	// address the table never holds (one on no attached network, or on the
	// loopback interface), whose sweep had no use for a reading.
	TableUnread bool
}

// localBit is the bit of a hardware address's first byte that says the
// address was assigned locally rather than by its maker (IEEE 802, the
// universal/local bit).
const localBit = 0x02

// describeLookups is how many devices are asked for their names at once.
const describeLookups = 16

// addressKind says whether a hardware address was assigned by its maker or
// set locally.
func addressKind(hardware net.HardwareAddr) string {
	switch {
	case len(hardware) == 0:
		return ""
	case hardware[0]&localBit != 0:
		return output.AddressLocal
	default:
		return output.AddressUniversal
	}
}

// finding builds the report of one device from the state the sweep kept.
func (e *Engine) finding(d *device) Finding {
	f := Finding{Addr: d.target.Addr, Latency: d.latency}
	methods := slices.Clone(d.methods)
	f.Up = len(methods) > 0
	hardware := d.entry.Hardware
	if !f.Up && len(hardware) > 0 {
		methods = []string{output.MethodNeighbourCache}
	}
	if len(methods) == 0 || (d.target.Answered && len(methods) == 1 && len(hardware) == 0) {
		// Nothing was learned here: either nothing is known of the
		// address, or all that is known is the connection it had already
		// answered, which the scan reports for itself.
		return f
	}
	f.Neighbour = &output.Neighbour{
		AddressKind: addressKind(hardware),
		Interface:   d.interfaceName(),
		Methods:     methods,
	}
	if len(hardware) > 0 {
		f.Neighbour.HardwareAddress = hardware.String()
	}
	e.nameMaker(f.Neighbour)
	return f
}

// nameMaker adds the organisation a device's hardware address is assigned
// to, when a vendor lookup is set. The lookup's reading of the kind of
// address is taken where it gives one of the two kinds there are, and an
// address set locally is never given a maker, whatever the lookup says.
// The maker's name is bounded like every value a lookup supplies.
func (e *Engine) nameMaker(n *output.Neighbour) {
	if e.cfg.Vendors == nil || n.HardwareAddress == "" {
		return
	}
	vendor, kind := e.cfg.Vendors(n.HardwareAddress)
	if kind == output.AddressUniversal || kind == output.AddressLocal {
		n.AddressKind = kind
	}
	if n.AddressKind != output.AddressLocal {
		n.Vendor = clampText(vendor)
	}
}

// describe asks each device that answered what it calls itself, when a name
// lookup is set: at most describeLookups at a time, and each after its turn
// in the caller's rate limit. A lookup's error is not reported: a device
// that names nothing is the ordinary case, and what a lookup wrote before
// it was cut short is kept. Whatever a lookup wrote is bounded before it
// goes any further (see clampNeighbour): the device chose it.
func (e *Engine) describe(ctx context.Context, pace func(context.Context) error, findings []Finding) {
	if e.cfg.Names == nil {
		return
	}
	slots := make(chan struct{}, describeLookups)
	var wg sync.WaitGroup
	defer wg.Wait()
	for i := range findings {
		f := &findings[i]
		if !f.Up || f.Neighbour == nil {
			continue
		}
		if ctx.Err() != nil || (pace != nil && pace(ctx) != nil) {
			return
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			_ = e.cfg.Names(ctx, f.Addr, f.Neighbour)
			clampNeighbour(f.Neighbour)
		})
	}
}
