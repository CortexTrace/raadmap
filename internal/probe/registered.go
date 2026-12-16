package probe

import (
	_ "embed" // registered_iana_tcp.tsv is compiled into the binary
	"strconv"
	"strings"
	"sync"
)

// This file is RaadMap's own registry of which service is expected on a
// TCP port. It answers one question only: when a port is open and nothing
// it said could be identified, what is that port registered or documented
// for? The answer is a guess from the port number and is always reported
// as a guess, never as an identification.
//
// It is built from two public sources and nothing else:
//
//   - the IANA Service Name and Transport Protocol Port Number Registry
//     (RFC 6335), embedded from registered_iana_tcp.tsv, which
//     registered_gen.go generates from the registry's own CSV form. IANA
//     and the IETF dedicate the protocol registries to the public domain
//     (CC0 1.0): https://www.iana.org/help/licensing-terms
//   - the defaults that products' own documentation states, in
//     registered_vendor.go, each with the document it was read from.
//
// No other scanner's port table was read or used.

//go:embed registered_iana_tcp.tsv
var ianaTCPData string

// RegistryIANA is the Source of a registration read from the IANA registry.
const RegistryIANA = "https://www.iana.org/assignments/service-names-port-numbers/"

// TCP port bounds.
const (
	minPort = 1
	maxPort = 65535
)

// Format of the embedded data file.
const (
	// registryComment starts a comment line.
	registryComment = "#"
	// registryRangeSeparator joins the two ends of a port range.
	registryRangeSeparator = "-"
)

// Registration says which service is expected on a port, and on whose word.
type Registration struct {
	// Name is the service name, for example "ssh" or "elasticsearch".
	Name string
	// Source is RegistryIANA, or the address of the vendor's document that
	// states the port as the product's default.
	Source string
}

// portRange is a run of ports registered to one service, such as the
// X Window System's 6000 to 6063.
type portRange struct {
	first, last int
	name        string
}

// registry is the loaded port table.
type registry struct {
	// single maps one port to its IANA service name.
	single map[int]string
	// ranges holds the assignments that cover several ports.
	ranges []portRange
	// vendor maps a port to the product default documented for it.
	vendor map[int]vendorDefault
}

// loadRegistry parses the embedded data once, on first use.
var loadRegistry = sync.OnceValue(func() *registry {
	r := &registry{single: make(map[int]string), vendor: make(map[int]vendorDefault)}
	for _, line := range strings.Split(ianaTCPData, "\n") {
		if line == "" || strings.HasPrefix(line, registryComment) {
			continue
		}
		ports, name, found := strings.Cut(line, "\t")
		if !found {
			continue
		}
		r.add(ports, name)
	}
	for _, v := range vendorDefaults {
		r.vendor[v.Port] = v
	}
	return r
})

// add records one line of the data file: a port or a "first-last" range.
func (r *registry) add(ports, name string) {
	first, last, isRange := strings.Cut(ports, registryRangeSeparator)
	lo, err := strconv.Atoi(first)
	if err != nil || lo < minPort || lo > maxPort {
		return
	}
	if !isRange {
		r.single[lo] = name
		return
	}
	hi, err := strconv.Atoi(last)
	if err != nil || hi < lo || hi > maxPort {
		return
	}
	r.ranges = append(r.ranges, portRange{first: lo, last: hi, name: name})
}

// Registered returns the service expected on a TCP port: the default a
// product documents for the port where RaadMap lists one (a product in
// wide use says more than an old registration few still run), and
// otherwise the IANA registration. It reports false for a port neither
// source names.
func Registered(port int) (Registration, bool) {
	if port < minPort || port > maxPort {
		return Registration{}, false
	}
	r := loadRegistry()
	if v, ok := r.vendor[port]; ok {
		return Registration{Name: v.Name, Source: v.Source}, true
	}
	if name, ok := r.single[port]; ok {
		return Registration{Name: name, Source: RegistryIANA}, true
	}
	for _, rng := range r.ranges {
		if port >= rng.first && port <= rng.last {
			return Registration{Name: rng.name, Source: RegistryIANA}, true
		}
	}
	return Registration{}, false
}
