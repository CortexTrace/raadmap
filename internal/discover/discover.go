// Package discover finds the devices on the networks this machine is
// directly attached to, without special privileges.
//
// A device must answer address resolution to be spoken to at all (ARP for
// IPv4, RFC 826; neighbour discovery for IPv6, RFC 4861), whatever its
// firewall does with the ports behind. So discover sends each address one
// ordinary datagram, or makes one ordinary connection attempt, which makes
// the operating system resolve the address; it then reads what the system
// learned from its neighbour table, which any program may read. Where the
// system lets an unprivileged program send echo requests it sends those,
// and it asks the IPv6 all-nodes group which devices are there.
//
// Nothing here builds a packet by hand, and nothing needs root. Every
// datagram waits its turn in the caller's rate limit, and a pass sends each
// address one datagram or one connection attempt, never more.
package discover

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
)

// VendorLookup names the organisation a hardware address block is assigned
// to in the IEEE registry, and says what kind of address it is. The address
// is given in lower case with colons. vendor is "" when the registry does
// not list the block or has not been downloaded; kind is
// output.AddressUniversal or output.AddressLocal, or "" when the lookup
// cannot tell, and the Engine then keeps its own reading of the address.
//
// The package that holds the registry supplies one; with none set no maker
// is reported. A lookup must not use the network.
type VendorLookup func(hardwareAddress string) (vendor, kind string)

// NameLookup asks the device at addr what it calls itself and writes what
// it learns into n: the device's names, its maker and model, the services
// it announces and its workgroup. A link-local address carries its
// interface as its zone. The lookup is called, in a sweep that asks for
// names (Request.Names), once for each device that answered, several at a
// time, and must return when ctx ends; what it wrote
// by then is kept, whatever error it returns.
//
// The package that speaks the naming protocols supplies one; with none set
// no name is reported beyond the reverse names of the scan.
type NameLookup func(ctx context.Context, addr netip.Addr, n *output.Neighbour) error

// Config sets up an Engine.
type Config struct {
	// Networks are the attached networks discovery may use; SystemNetworks
	// and Select supply them.
	Networks []Network
	// Loopback lets the addresses of the loopback interface count as
	// attached. They are this machine itself and have no hardware address,
	// so only a run that names the neighbour methods itself asks for this.
	Loopback bool
	// Named reports that the operator chose the interface, which lets the
	// all-nodes query go out on an interface that carries nothing but a
	// link-local address.
	Named bool
	// Vendors and Names add the maker of a hardware address and what a
	// device says of itself. Both are optional.
	Vendors VendorLookup
	Names   NameLookup
	// Excluded are the ports the run never sends to (--exclude-ports). The
	// empty datagram goes to the discard port, and is not sent when that
	// port is excluded for UDP. The zero value excludes nothing.
	Excluded ports.Excluded
	// Logf, when set, receives messages for a person watching the sweep.
	Logf func(format string, args ...any)
	// Notef, when set, receives what a person should be told however
	// little they asked to hear, because it can leave the result
	// incomplete: the sentence of a caveat of the run (see Engine.note).
	// Without one such a message goes to Logf.
	Notef func(format string, args ...any)
}

// Engine performs local network discovery. Make one with New, use it from
// one scan, and Close it.
type Engine struct {
	cfg Config
	// table reads the neighbour table; the system's reader outside tests.
	table tableReader
	// tableSupported reports whether table is a reader at all: false on a
	// system this build has none for, where every reading fails.
	tableSupported bool
	// echo sends echo requests; the system's sockets outside tests.
	echo pinger
	// knock sends the empty datagram, to knockPort; the system's sender
	// outside tests.
	knock     knockFunc
	knockPort uint16
	// now is the clock.
	now func() time.Time

	mu sync.Mutex
	// multicast holds the devices that answered the all-nodes query and
	// how quickly, for the sweep that follows.
	multicast map[netip.Addr]time.Duration
	// reading is how the readings of the neighbour table have gone so
	// far, for the report of the run (see TableReading).
	reading TableReading

	// rowsNoting lets one reading at a time keep and note the rows it
	// passed over, so the notes leave in the order of their figures (see
	// keepUnreadRows). It is never held together with mu.
	rowsNoting sync.Mutex
}

// New returns an Engine for the networks of cfg.
func New(cfg Config) *Engine {
	return &Engine{
		cfg:            cfg,
		table:          systemTable,
		tableSupported: tableSupported,
		echo:           newEchoer(),
		knock:          knock,
		knockPort:      discardPort,
		now:            time.Now,
		multicast:      make(map[netip.Addr]time.Duration),
	}
}

// Close releases the sockets the Engine opened.
func (e *Engine) Close() error {
	return e.echo.close()
}

// TableSupported reports whether this build can read the neighbour table of
// the system it was built for.
func TableSupported() bool {
	return tableSupported
}

// TableSupported reports whether this Engine has a reader for the neighbour
// table: what the package's TableSupported says for an Engine made by New,
// and what its script says for a scripted one (Script.NoTableReader). An
// Engine without one still sweeps, and finds devices by their answers
// alone; whoever says what it tries must not name the table among it.
func (e *Engine) TableSupported() bool {
	return e.tableSupported
}

// EchoError returns nil when this system lets the process send echo
// requests to addresses of the given family without privileges, and
// otherwise an error that says why not. Ask for each family a run reaches:
// a system may allow one and refuse the other.
func (e *Engine) EchoError(family Family) error {
	return e.echo.available(family)
}

// TableError returns nil when the neighbour table of this system can be
// read, and otherwise the reason it cannot. Reading it sends nothing. The
// answer is the caller's to act on: a failure here is not kept for the
// report of the run, which states what a sweep or the search for IPv6
// devices went without (see TableReading).
func (e *Engine) TableError(ctx context.Context) error {
	_, err := e.readTable(ctx)
	return err
}

// TableReading returns how the readings of the neighbour table have gone
// so far. Ask when the run is over, for its report: a reading that came
// back short, or not at all, can have cost the run a device.
func (e *Engine) TableReading() TableReading {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reading
}

// readTable reads the neighbour table, and keeps for the report of the run
// how many rows the reading passed over (see keepUnreadRows). The devices
// in the rest of the table are found as ever. A row whose hardware address
// is a group address is no device, and is left out (see devicesOnly).
//
// A reading that fails is returned as its error and nothing more is done
// with it here. What it costs depends on who asked, so the caller keeps it
// and says it (see sweepUnread and searchUnread).
func (e *Engine) readTable(ctx context.Context) ([]Entry, error) {
	entries, unread, err := e.table(ctx)
	if err != nil {
		return nil, err
	}
	e.keepUnreadRows(unread)
	return devicesOnly(entries), nil
}

// keepUnreadRows keeps, for the report of the run, how many rows a reading
// of the neighbour table passed over because it could not make sense of
// them, and tells the person running the scan. It is a note and not a
// message for the curious, because a device in such a row is found by its
// other answers or not at all.
//
// The figure kept is the most that any one reading passed over, and the
// note is the sentence the report's caveat gives (TableReading.Caveats),
// which says "at least". A run reads the table many times, so the note is
// said when the figure is first known and again only when a later reading
// passes over more: the last note said always carries the figure of the
// report, and a reading that passes over no more says nothing.
func (e *Engine) keepUnreadRows(unread int) {
	e.rowsNoting.Lock()
	defer e.rowsNoting.Unlock()
	e.mu.Lock()
	more := unread > e.reading.UnreadRows
	if more {
		e.reading.UnreadRows = unread
	}
	e.mu.Unlock()
	if more {
		e.note(output.NeighbourTablePartial(unread))
	}
}

// sweepUnread keeps, for the report of the run, that a sweep could not read
// the neighbour table, and tells the person running the scan that devices
// are then found by their answers alone. It is said once however many
// readings fail, and as a note, not as a message for the curious: a device
// that answers nothing else is missed, and that must not depend on the
// verbosity. The note and the caveat of the report (TableReading.Caveats)
// are one sentence, built from the same failure.
func (e *Engine) sweepUnread(err error) {
	if e.keepFirst(&e.reading.SweepFailure, err) {
		e.note(output.NeighbourTableUnread(err.Error()))
	}
}

// searchUnread keeps, for the report of the run, that the search for IPv6
// devices could not read the neighbour table, and tells the person running
// the scan what that costs: the devices the system already knew of are not
// added to those that answered. Like sweepUnread it is said once, as a
// note, in the sentence the report's caveat gives.
func (e *Engine) searchUnread(err error) {
	if e.keepFirst(&e.reading.SearchFailure, err) {
		e.note(output.IPv6SearchTableUnread(err.Error()))
	}
}

// keepFirst stores err in kept, a field of e.reading, when no failure is
// held there yet, and reports whether it did. The first failure of a kind
// is the one the note and the report both give.
func (e *Engine) keepFirst(kept *error, err error) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if *kept != nil {
		return false
	}
	*kept = err
	return true
}

// noteFormat hands the sentence of a caveat to Config.Notef as it stands.
const noteFormat = "%s"

// note tells the person running the scan of a caveat: it sends the
// caveat's sentence to Config.Notef, or to Config.Logf when no Notef is
// set. The engine words no note of its own. What it has to say that a
// person should not miss is a caveat of the run, and the sentence of a
// caveat is worded once, in internal/output, for the note and the report
// alike.
func (e *Engine) note(caveat output.Caveat) {
	if e.cfg.Notef != nil {
		e.cfg.Notef(noteFormat, caveat.Text)
		return
	}
	e.logf(noteFormat, caveat.Text)
}

// logf sends a message to Config.Logf when one is set.
func (e *Engine) logf(format string, args ...any) {
	if e.cfg.Logf != nil {
		e.cfg.Logf(format, args...)
	}
}

// Attached reports whether addr is on a network this machine reaches
// directly, so that its device would appear in the neighbour table.
func (e *Engine) Attached(addr netip.Addr) bool {
	_, ok := e.network(addr)
	return ok
}

// network returns the attached network that holds addr: the interface a
// link-local IPv6 address names as its zone, or else the smallest block
// that contains the address.
func (e *Engine) network(addr netip.Addr) (Network, bool) {
	var best Network
	found := false
	for _, n := range e.cfg.Networks {
		if n.Loopback && !e.cfg.Loopback {
			continue
		}
		if zone := addr.Zone(); zone != "" && zone != n.Interface {
			continue
		}
		if addr.Is6() && addr.IsLinkLocalUnicast() && addr.Zone() == "" {
			continue
		}
		if !n.Prefix.Contains(addr.WithZone("")) {
			continue
		}
		if !found || n.Prefix.Bits() > best.Prefix.Bits() {
			best, found = n, true
		}
	}
	return best, found
}

// Own reports whether addr is one of this machine's own addresses on the
// networks discovery may use, to which nothing is sent: a machine is not
// its own neighbour. The loopback addresses are left out of that. They are
// this machine too, but a run that asks for them wants them answered, and
// they answer like any device.
func (e *Engine) Own(addr netip.Addr) bool {
	for _, n := range e.cfg.Networks {
		if n.Loopback || n.Local.WithZone("") != addr.WithZone("") {
			continue
		}
		if addr.Zone() == "" || n.Local.Zone() == "" || addr.Zone() == n.Local.Zone() {
			return true
		}
	}
	return false
}
