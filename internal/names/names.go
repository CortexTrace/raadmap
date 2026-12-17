// Package names finds out what a device on the local network calls itself.
//
// # What the callers use
//
// Local network discovery calls one function for each device it has
// found, whose signature is fixed:
//
//	names.Lookup(ctx context.Context, ip netip.Addr) ([]output.DeviceName, names.Details, error)
//
// Details carries the device's maker, model, announced services and
// workgroup. A *Resolver has a Lookup method with the same signature, for
// a caller that wants to choose the sources or the time allowed, and Fill
// writes the answers into an output.Neighbour.
//
// # Where a name comes from
//
// Four sources are asked, side by side, each once:
//
//   - reverse DNS: the system's resolver is asked which names the address
//     resolves back to. Nothing is sent to the device.
//   - multicast DNS (RFC 6762): one datagram to the device's port 5353
//     asks for the name it claims for its address and for the service
//     types it announces (RFC 6763 section 9).
//   - NetBIOS (RFC 1002): one datagram to the device's port 137 asks for
//     its name table, which holds a Windows computer's name and its
//     workgroup or domain. IPv4 only, as the protocol is.
//   - UPnP: one search datagram to the device's port 1900 and, if it
//     answers, one HTTP request for the description it points to, which
//     holds its friendly name, maker and model (UPnP Device Architecture
//     1.1, sections 1.3 and 2).
//
// So a device is sent at most three datagrams and one HTTP request, and
// only at the address the caller gave: never to a multicast or broadcast
// address, and never to any other host a device's answer points at. A
// datagram whose port the run excludes is not sent, and a description is
// not fetched from a port the run excludes or from a fragile port (see
// probe.Fragile), whatever port the device's answer names.
//
// # Every answer is untrusted
//
// A name, a maker or a model is text the device chose. Each answer is
// accepted only from the address that was asked, is bounded in size and
// in time, and is stripped of control characters and cut to a fixed
// length before it is returned. The report writers clean it again.
//
// # Addresses outside a local network
//
// The three questions put to the device itself belong on a local network.
// For an address outside the private, link-local and unique-local ranges
// only the resolver is asked, unless Resolver.AnyAddress says the user
// named the address on purpose.
package names

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	portset "github.com/cortextrace/raadmap/internal/ports"
)

// Time allowed, by default.
const (
	// DefaultWait is how long a device is given to answer one datagram.
	// The UPnP architecture asks a sender to wait at least one second for
	// the answer to a search sent to one device (section 1.3.2).
	DefaultWait = 1500 * time.Millisecond
	// DefaultReverseTimeout bounds the reverse DNS lookup, as a scan's
	// own reverse lookups are bounded.
	DefaultReverseTimeout = 2 * time.Second
	// DescriptionTimeout bounds the one HTTP request for a UPnP
	// description: connecting, the headers and the body together.
	DescriptionTimeout = 2 * time.Second
)

// Bounds on what a lookup returns.
const (
	// maxNamesPerSource is the most names kept from one source.
	maxNamesPerSource = 4
	// maxServices is the most announced service types kept.
	maxServices = 32
	// maxTextRunes bounds a name, a maker, a model or a workgroup. The
	// UPnP architecture asks for fewer than 64 characters in each of its
	// fields; twice that is room for a device that says more.
	maxTextRunes = 128
)

// ErrNoAddress reports a lookup asked for something that is not one
// device's address: an invalid, unspecified or multicast address.
var ErrNoAddress = errors.New("not the address of one device")

// Details is what a device's own answers state beyond its names. Every
// field is untrusted text the device supplied, cleaned and bounded.
type Details struct {
	// Maker and Model are the manufacturer and the model in the device's
	// UPnP description.
	Maker string
	Model string
	// Services are the service types the device announces by multicast
	// DNS, for example "_ipp._tcp", sorted.
	Services []string
	// Workgroup is the workgroup or domain in the device's NetBIOS name
	// table.
	Workgroup string
}

// Apply writes the details into a device's record.
func (d Details) Apply(n *output.Neighbour) {
	n.Maker, n.Model, n.Services, n.Workgroup = d.Maker, d.Model, d.Services, d.Workgroup
}

// Resolver looks up devices' names. The zero value asks every source with
// the default time limits and is ready to use; a Resolver may be used by
// many goroutines at once.
type Resolver struct {
	// Without lists the sources not to ask, by the constants a name's
	// source is reported with: output.NameReverseDNS, output.NameMDNS,
	// output.NameNetBIOS and output.NameUPnP.
	Without []string
	// Wait is how long a device is given to answer one datagram; zero
	// means DefaultWait.
	Wait time.Duration
	// ReverseTimeout bounds the reverse DNS lookup; zero means
	// DefaultReverseTimeout.
	ReverseTimeout time.Duration
	// DNS answers the reverse lookup; nil means the system's resolver.
	DNS ReverseResolver
	// AnyAddress lets the device itself be asked even when its address
	// is outside the private, link-local and unique-local ranges. Set it
	// only when the user named the address or its range explicitly.
	AnyAddress bool
	// UserAgent is sent with the UPnP description request; empty means
	// RaadMap's own.
	UserAgent string
	// Excluded are the ports the run never sends to (--exclude-ports). A
	// source whose datagram goes to an excluded UDP port is not asked, and
	// a description on an excluded TCP port is not fetched. The zero value
	// excludes nothing.
	Excluded portset.Excluded

	// The tests replace the well-known ports, the network and the time a
	// description may take.
	ports              ports
	send               func(ctx context.Context, q question, accept func(answer []byte) bool) error
	descriptionTimeout time.Duration
}

// ports holds the port each protocol is asked on; a zero means the
// protocol's well-known port.
type ports struct {
	mdns    uint16
	netbios uint16
	ssdp    uint16
}

// finding is what one source learned about a device.
type finding struct {
	// names are the names the source gave, most telling first.
	names []string
	// details holds whatever else the source stated.
	details Details
}

// source is one way of asking for a device's names.
type source struct {
	// name is the constant the source's names are reported with.
	name string
	// direct reports that the source sends to the device itself.
	direct bool
	// ask puts the source's question and returns what it learned.
	ask func(r *Resolver, ctx context.Context, ip netip.Addr) finding
}

// sources lists every source in the order its names are returned.
var sources = []source{
	{name: output.NameReverseDNS, ask: (*Resolver).reverse},
	{name: output.NameMDNS, direct: true, ask: (*Resolver).mdns},
	{name: output.NameNetBIOS, direct: true, ask: (*Resolver).netbios},
	{name: output.NameUPnP, direct: true, ask: (*Resolver).upnp},
}

// Lookup asks every source what the device at ip calls itself, with the
// default settings. This is the function local network discovery calls:
//
//	names.Lookup(ctx context.Context, ip netip.Addr) ([]output.DeviceName, names.Details, error)
//
// See Resolver.Lookup for what it sends and returns.
func Lookup(ctx context.Context, ip netip.Addr) ([]output.DeviceName, Details, error) {
	return new(Resolver).Lookup(ctx, ip)
}

// Lookup asks the sources what the device at ip calls itself and returns
// its names, each with where it came from, and what else its answers
// state. The names are in a fixed order: reverse DNS, multicast DNS,
// NetBIOS, UPnP.
//
// A source that gives no answer is not an error: most devices answer only
// some of them, and a device that answers none returns no names. The
// error is ErrNoAddress for an address that is not one device's, or the
// context's error when it ended before the sources had finished; what was
// learned by then is still returned.
func (r *Resolver) Lookup(ctx context.Context, ip netip.Addr) ([]output.DeviceName, Details, error) {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, Details{}, ErrNoAddress
	}
	asked := r.sourcesFor(ip)
	found := make([]finding, len(asked))
	var wait sync.WaitGroup
	for i, s := range asked {
		wait.Go(func() { found[i] = s.ask(r, ctx, ip) })
	}
	wait.Wait()
	var names []output.DeviceName
	var details Details
	for i, s := range asked {
		for _, name := range found[i].names {
			names = append(names, output.DeviceName{Name: name, Source: s.name})
		}
		details = details.merge(found[i].details)
	}
	return names, details, ctx.Err()
}

// Fill looks the device at ip up with the default settings and writes
// what it learned into the device's record: its names, maker, model,
// services and workgroup.
func Fill(ctx context.Context, ip netip.Addr, n *output.Neighbour) error {
	return new(Resolver).Fill(ctx, ip, n)
}

// Fill looks the device at ip up and writes what it learned into the
// device's record: its names, maker, model, services and workgroup.
func (r *Resolver) Fill(ctx context.Context, ip netip.Addr, n *output.Neighbour) error {
	names, details, err := r.Lookup(ctx, ip)
	n.Names = names
	details.Apply(n)
	return err
}

// sourcesFor returns the sources to ask about ip: every one the caller
// did not leave out, less those that send to the device itself when its
// address is not a local network's.
func (r *Resolver) sourcesFor(ip netip.Addr) []source {
	direct := r.AnyAddress || isLocalNetwork(ip)
	var asked []source
	for _, s := range sources {
		if slices.Contains(r.Without, s.name) || (s.direct && !direct) {
			continue
		}
		asked = append(asked, s)
	}
	return asked
}

// isLocalNetwork reports whether ip is in a range used on local networks:
// private (RFC 1918), unique local (RFC 4193), link-local or loopback.
func isLocalNetwork(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback()
}

// merge returns d with the fields other states filled in. Each field has
// one source, so nothing is ever overwritten.
func (d Details) merge(other Details) Details {
	if other.Maker != "" {
		d.Maker = other.Maker
	}
	if other.Model != "" {
		d.Model = other.Model
	}
	if len(other.Services) > 0 {
		d.Services = other.Services
	}
	if other.Workgroup != "" {
		d.Workgroup = other.Workgroup
	}
	return d
}

// wait returns how long a device is given to answer one datagram.
func (r *Resolver) wait() time.Duration {
	if r.Wait > 0 {
		return r.Wait
	}
	return DefaultWait
}
