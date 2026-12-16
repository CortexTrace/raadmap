package discover

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file runs a sweep: the passes over a set of addresses, and the
// reading of the neighbour table that follows each.

// Limits and defaults of a sweep.
const (
	// sweepBatch is how many addresses a sweep works on at a time. Every
	// address being resolved holds an entry in the system's neighbour
	// table, and that table is small (Linux keeps at most 1024 entries by
	// default, arp(7) gc_thresh3), so a sweep never has more than a
	// quarter of that in question at once.
	sweepBatch = 256
	// defaultInFlight is how many datagrams and connection attempts await
	// their answer at once when the caller does not say.
	defaultInFlight = 64
	// defaultWait is how long an answer may take when the caller does not
	// say.
	defaultWait = 2 * time.Second
	// verifyLimit is how long a sweep waits for the system to finish
	// checking a hardware address it held from earlier: the delay before
	// the first probe, then three probes a second apart (RFC 4861 section
	// 10: DELAY_FIRST_PROBE_TIME, MAX_UNICAST_SOLICIT, RETRANS_TIMER).
	verifyLimit = 8 * time.Second
	// verifyPoll is how often the table is read again meanwhile.
	verifyPoll = 250 * time.Millisecond
	// connectionPassEvery makes every second pass a connection attempt when
	// the caller offers one.
	connectionPassEvery = 2
)

// ConnectionPasses returns how many of a sweep's passes are connection
// attempts when the caller offers one (Request.Connect): every second pass.
// A sweep of one pass makes none, so a caller can say what its sweep will
// do without running it.
func ConnectionPasses(passes int) int {
	return max(passes, 1) / connectionPassEvery
}

// Target is one address a sweep looks for.
type Target struct {
	// Addr is the address.
	Addr netip.Addr
	// Answered reports that the address has already answered a connection
	// attempt. Nothing more is sent to it; the sweep only reads what the
	// neighbour table says of it.
	Answered bool
}

// ConnectFunc makes one ordinary connection attempt to addr for the given
// pass of a sweep, and reports whether the device answered it, by accepting
// or by refusing, and how quickly.
type ConnectFunc func(ctx context.Context, addr netip.Addr, pass int) (latency time.Duration, answered bool)

// Request describes one sweep.
type Request struct {
	// Targets are the addresses to look for.
	Targets []Target
	// Passes is how many times the sweep goes over the addresses that have
	// not answered yet; less than one means one. Each pass sends an
	// address at most one datagram or one connection attempt.
	Passes int
	// Echo makes a pass send each such address an echo request, where the
	// system allows it.
	Echo bool
	// Datagram makes a pass send an empty datagram to each address it
	// sends no echo request to, so that the system resolves the address.
	Datagram bool
	// Connect, when set, makes every second pass one connection attempt in
	// place of the datagram.
	Connect ConnectFunc
	// Names asks each device that answered what it calls itself, when the
	// Engine was given a name lookup. A device is then sent the lookup's
	// own questions on top of the sweep's, so only a run whose purpose is
	// to find devices asks for it.
	Names bool
	// Wait is how long an answer may take; zero means two seconds.
	Wait time.Duration
	// Pace, when set, is called before each datagram or connection attempt
	// and returns when the caller's rate limit allows it.
	Pace func(ctx context.Context) error
	// InFlight is how many datagrams and connection attempts may await
	// their answer at once; zero means 64.
	InFlight int
}

// withDefaults fills in what the caller left unset.
func (r Request) withDefaults() Request {
	r.Passes = max(r.Passes, 1)
	if r.Wait <= 0 {
		r.Wait = defaultWait
	}
	if r.InFlight <= 0 {
		r.InFlight = defaultInFlight
	}
	return r
}

// device is what a sweep knows of one target while it runs.
type device struct {
	target Target
	// network is the attached network that holds the address, when
	// attached is set.
	network  Network
	attached bool
	// own marks one of this machine's own addresses, and quiet an address
	// nothing is sent to: an own address, or the network or broadcast
	// address of its block.
	own, quiet bool
	// methods lists how the device has answered so far, and latency how
	// quickly it first did when that could be timed.
	methods []string
	latency time.Duration
	// entry is the device's row in the neighbour table, when it has one
	// with a hardware address.
	entry Entry
}

// interfaceName names the interface the device was seen on: the one its
// neighbour entry names or, failing that, the one of its network.
func (d *device) interfaceName() string {
	if d.entry.Interface != "" {
		return d.entry.Interface
	}
	return d.network.Interface
}

// answer records one way the device answered.
func (d *device) answer(method string, latency time.Duration) {
	if !slices.Contains(d.methods, method) {
		d.methods = append(d.methods, method)
	}
	if d.latency == 0 {
		d.latency = latency
	}
}

// tabled reports whether the neighbour table could hold the device: it is
// on an attached network, and not on the loopback interface, whose
// addresses are this machine itself and are never resolved.
func (d *device) tabled() bool {
	return d.attached && !d.network.Loopback
}

// pending reports whether the sweep should still send to the device. A
// target that had already answered a connection has that answer among its
// methods from the start (see Engine.devices), so it is never pending.
func (d *device) pending() bool {
	return !d.quiet && len(d.methods) == 0
}

// Sweep looks for every target and returns one Finding for each, in the
// order given. It sends only to targets on an attached network (and, on
// the passes of connection attempts, to whichever targets the caller's
// ConnectFunc reaches), and reads the neighbour table for the rest.
func (e *Engine) Sweep(ctx context.Context, req Request) []Finding {
	req = req.withDefaults()
	findings := make([]Finding, 0, len(req.Targets))
	for batch := range slices.Chunk(req.Targets, sweepBatch) {
		findings = append(findings, e.sweepBatch(ctx, req, batch)...)
	}
	if req.Names {
		e.describe(ctx, req.Pace, findings)
	}
	return findings
}

// sweepBatch runs the passes over one batch of targets.
//
// It keeps whether any of its readings of the neighbour table failed, and
// says so in the finding of each device the table could have held
// (Finding.TableUnread). That is a fact of this batch alone: a batch whose
// readings all succeeded judged its devices with the table, whatever
// happened to a batch before it.
func (e *Engine) sweepBatch(ctx context.Context, req Request, targets []Target) []Finding {
	devices := e.devices(targets)
	started := e.now()
	before, unread := e.snapshot(ctx, devices)
	settled := false
	for pass := 1; pass <= req.Passes && ctx.Err() == nil; pass++ {
		pending := pendingOf(devices)
		if len(pending) == 0 {
			break
		}
		if sent := e.pass(ctx, req, pass, pending); !sent && pass > 1 {
			break
		}
		if e.settle(ctx, devices, started, before) {
			unread = true
		}
		settled = true
	}
	if !settled {
		// Nothing was left to send to: the table as it stands says what
		// there is to say of each device.
		absorb(devices, before, started, before)
	}
	findings := make([]Finding, len(devices))
	for i, d := range devices {
		findings[i] = e.finding(d)
		findings[i].TableUnread = unread && d.tabled()
	}
	return findings
}

// devices sets up the state of a batch: which network each target is on,
// which are never sent to, and what is already known of each.
func (e *Engine) devices(targets []Target) []*device {
	devices := make([]*device, len(targets))
	for i, t := range targets {
		d := &device{target: t, own: e.Own(t.Addr)}
		d.network, d.attached = e.network(t.Addr)
		d.quiet = d.own || (d.attached && d.network.reserved(t.Addr))
		if t.Answered {
			d.answer(output.MethodConnection, 0)
		}
		if latency, answered := e.multicastAnswer(t.Addr); answered {
			d.answer(output.MethodMulticast, latency)
		}
		devices[i] = d
	}
	return devices
}

// pendingOf returns the devices a pass should still send to.
func pendingOf(devices []*device) []*device {
	var pending []*device
	for _, d := range devices {
		if d.pending() {
			pending = append(pending, d)
		}
	}
	return pending
}

// snapshot reads the neighbour table when any device of the batch could be
// in it. A table that cannot be read is noted once and taken as empty:
// devices are then found by their answers alone, and unread tells the
// caller so. A batch with no device the table could hold makes no reading,
// and none has failed.
func (e *Engine) snapshot(ctx context.Context, devices []*device) (table snapshot, unread bool) {
	if !slices.ContainsFunc(devices, (*device).tabled) {
		return snapshot{}, false
	}
	entries, err := e.readTable(ctx)
	if err != nil {
		e.sweepUnread(err)
		return snapshot{}, true
	}
	return newSnapshot(entries), false
}

// absorb takes into each device what a reading of the neighbour table says
// of it: its hardware address, and whether it answered address resolution
// during the sweep. An entry an administrator set by hand says nothing of
// whether the device is there, and is passed over.
func absorb(devices []*device, table snapshot, started time.Time, before snapshot) {
	for _, d := range devices {
		entry, listed := table[d.target.Addr]
		if !d.attached || d.own || !listed || !entry.Complete() || entry.Permanent {
			continue
		}
		d.entry = entry
		if entry.answered(started, before) {
			d.answer(output.MethodNeighbourTable, 0)
		}
	}
}

// settle reads the neighbour table after a pass. While the system is still
// checking a hardware address it held from earlier for a device that has
// not answered, it reads again, for at most verifyLimit: the check ends
// with the address confirmed or dropped. It reports whether any of its
// readings failed.
func (e *Engine) settle(ctx context.Context, devices []*device, started time.Time, before snapshot) (unread bool) {
	deadline := e.now().Add(verifyLimit)
	for {
		table, failed := e.snapshot(ctx, devices)
		unread = unread || failed
		absorb(devices, table, started, before)
		if !verifying(devices, table) || !e.now().Before(deadline) {
			return unread
		}
		select {
		case <-ctx.Done():
			return unread
		case <-time.After(verifyPoll):
		}
	}
}

// verifying reports whether the system is checking the hardware address of
// a device that has not answered yet.
func verifying(devices []*device, table snapshot) bool {
	for _, d := range devices {
		if d.attached && d.pending() && table[d.target.Addr].Verifying {
			return true
		}
	}
	return false
}
