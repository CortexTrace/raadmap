package output

// This file builds the fixtures for local network discovery. Every address
// is reserved for documentation (RFC 5737) and every hardware address comes
// from the block reserved for it (RFC 7042), or is that block with the
// locally administered bit set; the makers and names are invented.

// fixtureNeighbour sets every field of Neighbour and DeviceName, with a name
// from every source and every way a device can answer during a scan.
func fixtureNeighbour() *Neighbour {
	return &Neighbour{
		HardwareAddress: "00:00:5e:00:53:07",
		AddressKind:     AddressUniversal,
		Vendor:          "Example Networks",
		Interface:       "lo0",
		Methods:         []string{MethodConnection, MethodNeighbourTable, MethodEcho, MethodMulticast, MethodDatagram},
		Names: []DeviceName{
			{Name: "lab-printer.local", Source: NameMDNS},
			{Name: "LABPRINTER", Source: NameNetBIOS},
			{Name: "Lab printer, second floor", Source: NameUPnP},
			{Name: "printer.lab.test", Source: NameReverseDNS},
		},
		Maker:     "Example Networks",
		Model:     "Lab Printer 9",
		Services:  []string{"_ipp._tcp", "_http._tcp"},
		Workgroup: "LAB",
	}
}

// devicesReport is the local network discovery docs/OUTPUT.md shows in every
// format: a gateway that answered every way, a telephone that filters every
// port and hides its maker behind a randomised address, a printer that names
// itself, a device the operating system remembers and that did not answer,
// and an address nothing is at.
func devicesReport() Report {
	const network = "en0"
	return Report{
		Version:  "0.1.0-dev",
		Args:     []string{"raadmap", "--local-network", "192.0.2.1-5"},
		Started:  fixtureStarted,
		Finished: fixtureFinished,
		Stats: Stats{
			Hosts: 5, Elapsed: fixtureElapsed,
			HostDetails: []Host{
				{IP: "192.0.2.1", ReverseNames: []string{"gateway.lab.test"}, Up: true, LatencyMS: 1.84,
					Neighbour: &Neighbour{HardwareAddress: "00:00:5e:00:53:01", AddressKind: AddressUniversal,
						Vendor: "Example Networks", Interface: network,
						Methods: []string{MethodEcho, MethodNeighbourTable}}},
				{IP: "192.0.2.2", Up: true,
					Neighbour: &Neighbour{HardwareAddress: "02:00:5e:00:53:2a", AddressKind: AddressLocal,
						Interface: network, Methods: []string{MethodNeighbourTable}}},
				{IP: "192.0.2.3", Up: true, LatencyMS: 3.2,
					Neighbour: &Neighbour{HardwareAddress: "00:00:5e:00:53:03", AddressKind: AddressUniversal,
						Vendor: "Example Networks", Interface: network,
						Methods: []string{MethodDatagram, MethodNeighbourTable},
						Names:   []DeviceName{{Name: "lab-printer.local", Source: NameMDNS}, {Name: "LABPRINTER", Source: NameNetBIOS}},
						Maker:   "Example Networks", Model: "Lab Printer 9",
						Services: []string{"_ipp._tcp", "_http._tcp"}, Workgroup: "LAB"}},
				{IP: "192.0.2.4",
					Neighbour: &Neighbour{HardwareAddress: "00:00:5e:00:53:04", AddressKind: AddressUniversal,
						Vendor: "Example Networks", Interface: network, Methods: []string{MethodNeighbourCache}}},
				{IP: "192.0.2.5"},
			},
		},
	}
}
