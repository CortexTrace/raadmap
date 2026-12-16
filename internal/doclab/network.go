package doclab

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/cortextrace/raadmap/internal/discover"
	"github.com/cortextrace/raadmap/internal/output"
)

// This file is the laboratory's scripted local network: the networks a
// machine is attached to, the neighbour table its operating system keeps
// and what each device answers. No real network answers the same way
// twice, and a page cannot show one machine's neighbours to the world, so
// an example of local network discovery is a run of the command on this
// network. The command does everything else as it does on a real one: the
// plan, the sweep, the names, the makers and the report.
//
// Every address is reserved for documentation (RFC 5737), every hardware
// address comes from the block reserved for it (RFC 7042), or is that block
// with the locally administered bit set, and the names are invented.
//
// The network holds five addresses of interest:
//
//   - a gateway, which answers an echo request and address resolution, and
//     gives one name when it is asked;
//   - a telephone, which answers address resolution and nothing else, and
//     hides its maker behind a randomised hardware address;
//   - a printer, which answers an echo request and says a good deal of
//     itself when it is asked its names;
//   - a device the operating system remembers from before the run, which
//     gives no answer during it;
//   - an address nothing is at.
//
// The neighbour table also holds two rows the reader cannot make sense of,
// so that the examples show the caveat a run then carries.

// The scripted network, in the words of a command line.
const (
	// NetworkInterface is the interface the scripted network is on.
	NetworkInterface = "en0"
	// NetworkTargets names the five addresses of interest, as an example's
	// command line gives them.
	NetworkTargets = "192.0.2.1-5"
)

// The addresses of the scripted network.
const (
	networkBlock    = "192.0.2.0/29"
	networkLocal    = "192.0.2.6"
	gatewayAddr     = "192.0.2.1"
	telephoneAddr   = "192.0.2.2"
	printerAddr     = "192.0.2.3"
	rememberedAddr  = "192.0.2.4"
	loopbackName    = "lo0"
	loopbackBlock   = "127.0.0.0/8"
	gatewayHardware = "00:00:5e:00:53:01"
	// telephoneHardware has the locally administered bit set, as an
	// address randomised for privacy has.
	telephoneHardware  = "02:00:5e:00:53:2a"
	printerHardware    = "00:00:5e:00:53:03"
	rememberedHardware = "00:00:5e:00:53:04"
)

// unreadRows is how many rows of the scripted neighbour table are in a form
// the reader cannot make sense of.
const unreadRows = 2

// What the devices say of themselves when they are asked their names.
const (
	gatewayName       = "gateway.local"
	printerMDNSName   = "lab-printer.local"
	printerNetBIOS    = "LABPRINTER"
	printerMaker      = "Example Networks"
	printerModel      = "Lab Printer 9"
	printerWorkgroup  = "LAB"
	printerServiceIPP = "_ipp._tcp"
	printerServiceWeb = "_http._tcp"
)

// Networks returns the networks the scripted machine is attached to: its
// loopback interface, and one network of addresses reserved for
// documentation.
func Networks() []discover.Network {
	return []discover.Network{
		{Interface: loopbackName, Prefix: netip.MustParsePrefix(loopbackBlock), Local: netip.MustParseAddr(Address), Loopback: true},
		{Interface: NetworkInterface, Prefix: netip.MustParsePrefix(networkBlock), Local: netip.MustParseAddr(networkLocal)},
	}
}

// NetworkScript returns how the scripted network behaves for a run that
// starts at now: the neighbour table and the devices that answer an echo
// request. The rows of the devices that answer address resolution are
// stamped with now, as a system stamps a row it has just confirmed; the row
// of the remembered device carries no time and never changes, so the run
// takes it for an entry held from earlier.
func NetworkScript(now time.Time) discover.Script {
	return discover.Script{
		Table: []discover.Entry{
			row(gatewayAddr, gatewayHardware, now),
			row(telephoneAddr, telephoneHardware, now),
			row(printerAddr, printerHardware, now),
			row(rememberedAddr, rememberedHardware, time.Time{}),
		},
		UnreadRows: unreadRows,
		Echo:       []netip.Addr{netip.MustParseAddr(gatewayAddr), netip.MustParseAddr(printerAddr)},
	}
}

// row is one row of the scripted neighbour table.
func row(address, hardware string, confirmed time.Time) discover.Entry {
	parsed, err := net.ParseMAC(hardware)
	if err != nil {
		// The addresses are constants of this file, so one that cannot be
		// read is a mistake here and nothing a caller can handle.
		panic("doclab: " + err.Error())
	}
	return discover.Entry{
		Addr:      netip.MustParseAddr(address),
		Hardware:  parsed,
		Interface: NetworkInterface,
		Confirmed: confirmed,
	}
}

// DeviceNames is the name lookup of the scripted network: it writes into n
// what the device at addr says of itself, as the lookup of internal/names
// does on a real network. The gateway answers the multicast DNS question
// with one name, the printer answers every question, and no other device
// answers any. No name comes from reverse DNS: a command on the scripted
// network runs with -n, which asks for none.
func DeviceNames(_ context.Context, addr netip.Addr, n *output.Neighbour) error {
	switch addr.String() {
	case gatewayAddr:
		n.Names = []output.DeviceName{{Name: gatewayName, Source: output.NameMDNS}}
	case printerAddr:
		n.Names = []output.DeviceName{
			{Name: printerMDNSName, Source: output.NameMDNS},
			{Name: printerNetBIOS, Source: output.NameNetBIOS},
		}
		n.Maker, n.Model, n.Workgroup = printerMaker, printerModel, printerWorkgroup
		n.Services = []string{printerServiceIPP, printerServiceWeb}
	}
	return nil
}
