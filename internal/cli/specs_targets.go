package cli

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/ports"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/targets"
)

// Bounds on counts given on the command line.
const (
	// maxTargetsCeiling is the most addresses -max-targets may be raised
	// to: every IPv4 address, or on a 32-bit system, whose whole numbers
	// stop short of that, the largest number it holds.
	maxTargetsCeiling = min(1<<32, math.MaxInt)
)

// allSpecs returns every option RaadMap accepts.
func allSpecs() []*spec {
	var all []*spec
	for _, group := range [][]*spec{targetSpecs(), portSpecs(), discoverySpecs(), identifySpecs(), timingSpecs(), outputSpecs(), otherSpecs()} {
		all = append(all, group...)
	}
	return all
}

// targetSpecs are the options that say what to scan.
func targetSpecs() []*spec {
	return []*spec{
		{
			long: []string{"targets"}, kind: value, arg: "LIST", topic: topicTargets,
			help:  "Targets, separated by commas: host names, addresses, ranges (127.0.0.1-4, 127.0.0.1-127.0.0.4) and CIDR blocks, IPv4 or IPv6. Targets may also be given as plain arguments.",
			apply: list(func(o *Options) *[]string { return &o.Targets }),
		},
		{
			long: []string{"targets-file"}, short: []string{"iL"}, kind: value, arg: "FILE", topic: topicTargets,
			help:  "Read more targets from FILE, separated by spaces, commas or new lines; \"#\" starts a comment. \"-\" reads standard input.",
			apply: list(func(o *Options) *[]string { return &o.TargetFiles }),
		},
		{
			long: []string{"exclude"}, kind: value, arg: "LIST", topic: topicTargets,
			help:  "Never connect to these addresses, written like targets. A name that cannot be resolved stops the scan rather than being skipped.",
			apply: list(func(o *Options) *[]string { return &o.Excludes }),
		},
		{
			long: []string{"exclude-file", "excludefile"}, kind: value, arg: "FILE", topic: topicTargets,
			help:  "Read addresses never to connect to from FILE, in the format of -targets-file.",
			apply: list(func(o *Options) *[]string { return &o.ExcludeFiles }),
		},
		{
			long: []string{"max-targets"}, kind: value, arg: "N", topic: topicTargets,
			help: "Refuse to start when the targets expand to more than N addresses, so a slip such as /8 for /28 stops with a message.",
			def:  "65536",
			apply: func(o *Options, v string) error {
				n, err := parseInt(v, 1, maxTargetsCeiling)
				if err != nil {
					return err
				}
				o.MaxTargets.set(n)
				return nil
			},
		},
		{
			long: []string{"ipv6"}, short: []string{"6"}, topic: topicTargets,
			help:  "Use only IPv6: names resolve to their IPv6 addresses and an IPv4 target is refused. Without -4 or -6 both families are used, and an IPv6 address needs no option.",
			apply: on(func(o *Options) *bool { return &o.OnlyIPv6 }),
		},
		{
			long: []string{"ipv4"}, short: []string{"4"}, topic: topicTargets,
			help:  "Use only IPv4: names resolve to their IPv4 addresses and an IPv6 target is refused.",
			apply: on(func(o *Options) *bool { return &o.OnlyIPv4 }),
		},
		{
			long: []string{"list-targets"}, short: []string{"sL"}, topic: topicTargets,
			help:  "List the addresses the targets expand to and stop. Nothing is sent to any of them.",
			apply: on(func(o *Options) *bool { return &o.ListOnly }),
		},
	}
}

// portSpecs are the options that say which ports to scan.
func portSpecs() []*spec {
	return []*spec{
		{
			long: []string{"ports"}, short: []string{"p"}, kind: value, arg: "PORTS", topic: topicPorts,
			help: "Ports to scan: numbers, ranges and named sets separated by commas (22,80,8000-8100). \"-\" or \"all\" is every port; \"-1024\" and \"60000-\" are open-ended ranges; top100, top1000 and topN are the N most common. \"T:\" before an item makes it and the items after it TCP ports and \"U:\" makes them UDP ports (U:53,161,T:22); an item before any such mark is for every kind of scan asked for.",
			def:  ports.SetTop1000 + " for TCP, " + ports.SetTop100 + " for UDP",
			apply: func(o *Options, v string) error {
				if _, err := ports.ParseSelection(v); err != nil {
					return err
				}
				o.Ports.set(v)
				return nil
			},
		},
		{
			long: []string{"top-ports"}, kind: value, arg: "N", topic: topicPorts,
			help:  "Scan the N most common ports, by RaadMap's own ranking, of each transport scanned.",
			apply: number(func(o *Options) *setting[int] { return &o.TopPorts }, ports.MinPort, ports.MaxPort),
		},
		{
			long: []string{"fast"}, short: []string{"F"}, topic: topicPorts,
			help:  "Scan the fast set: the 100 most common ports of each transport scanned.",
			apply: on(func(o *Options) *bool { return &o.Fast }),
		},
		{
			long: []string{"exclude-ports"}, kind: value, arg: "PORTS", topic: topicPorts,
			help: "Never send to these ports, written like -ports. Host discovery, local network discovery and the name lookup of -sn and --local-network leave them alone too, and so does every probe that chooses a port of its own.",
			apply: func(o *Options, v string) error {
				if _, err := ports.ParseSelection(v); err != nil {
					return err
				}
				o.ExcludePorts = v
				return nil
			},
		},
		{
			long: []string{"in-order"}, short: []string{"r"}, topic: topicPorts,
			help:  "Take ports in ascending order. RaadMap always does; the option is accepted so existing command lines keep working.",
			def:   alwaysOn,
			apply: always("takes ports in ascending order"),
		},
	}
}

// discoverySpecs are the options that control host discovery and names.
func discoverySpecs() []*spec {
	discoveryPorts := func(o *Options, v string) error {
		if _, err := ports.Parse(v); err != nil {
			return err
		}
		o.DiscoveryPorts.set(v)
		o.ConnectionDiscovery = true
		return nil
	}
	return slices.Concat(connectionDiscoverySpecs(discoveryPorts), packetDiscoverySpecs(), localDiscoverySpecs(), nameSpecs())
}

// connectionDiscoverySpecs are the options for host discovery as a whole
// and by connection. discoveryPorts stores a list of discovery ports.
func connectionDiscoverySpecs(discoveryPorts func(o *Options, v string) error) []*spec {
	return []*spec{
		{
			long: []string{"skip-discovery"}, short: []string{"Pn", "P0", "PN"}, topic: topicDiscovery,
			help:  "Scan every target without first checking that it answers. Slower on empty address space, but finds hosts that answer on none of the discovery ports. Every target is reported up, as this option says; one that answered nothing is up because -Pn said so, and the report says that.",
			apply: on(func(o *Options) *bool { return &o.SkipDiscovery }),
		},
		{
			long: []string{"discovery-only"}, short: []string{"sn", "sP"}, topic: topicDiscovery,
			help:  "Find which hosts are up and stop: no port is scanned.",
			apply: on(func(o *Options) *bool { return &o.DiscoveryOnly }),
		},
		{
			long: []string{"discovery-ports"}, kind: value, arg: "PORTS", topic: topicDiscovery,
			help:  "Ports host discovery connects to. A host that accepts or refuses a connection on any of them is up. Named, they keep discovery to these ports even in a run that may send packets of its own making, which otherwise asks a target on no attached network by echo, timestamp, a SYN to 443 and an ACK to 80.",
			def:   "22,80,443,445",
			apply: discoveryPorts,
		},
		{
			short: []string{"PS"}, kind: joined, arg: "PORTS", topic: topicDiscovery,
			help: "The same as -discovery-ports, with the list joined on (-PS22,443); alone it keeps the default ports. RaadMap completes each connection and closes it, unless the run sends packets of its own making for another option: it then sends a bare SYN and answers a SYN-ACK with a reset.",
			apply: func(o *Options, v string) error {
				o.ConnectionDiscovery = true
				if v == "" {
					return nil
				}
				return discoveryPorts(o, v)
			},
		},
	}
}

// packetDiscoverySpecs are the methods of host discovery by packet beside
// -PS. Each may be combined with the others and with -PS, -PE and -PR; a
// host that answers any of them is up.
func packetDiscoverySpecs() []*spec {
	portList := func(field func(o *Options) *setting[string]) func(*Options, string) error {
		return func(o *Options, v string) error {
			if v != "" {
				if _, err := ports.Parse(v); err != nil {
					return err
				}
			}
			field(o).set(v)
			return nil
		}
	}
	return []*spec{
		{
			short: []string{"PA"}, kind: joined, arg: "PORTS", topic: topicDiscovery,
			help:  "Find hosts by sending each port a TCP ACK (-PA80,443); alone it uses port 80. Every TCP port, open or closed, answers an ACK that belongs to no connection with a reset, so this finds a host whose filter drops connection attempts and lets such segments through. It needs the right to send packets of RaadMap's own making. Ports --exclude-ports names are left out, and the option is refused when none is left.",
			apply: portList(func(o *Options) *setting[string] { return &o.ACKDiscovery }),
		},
		{
			short: []string{"PU"}, kind: joined, arg: "PORTS", topic: topicDiscovery,
			help:  "Find hosts by sending each UDP port a datagram (-PU53,161): the request written for the port, or an empty one; alone it uses port 33434, which IANA registers for tracing routes and almost nothing listens on. An answer, or a report from the host that nothing listens on the port, shows the host. It goes through an ordinary socket and needs no special privileges. A UDP scan with no method of discovery named adds it by itself, unless --exclude-ports names port 33434. Ports --exclude-ports names are left out, and the option is refused when none is left.",
			apply: portList(func(o *Options) *setting[string] { return &o.UDPDiscovery }),
		},
		{
			short: []string{"PY"}, kind: joined, arg: "PORTS", topic: topicDiscovery,
			help:  "Find hosts by sending each port an SCTP INIT (-PY3868); alone it uses port 80. An INIT-ACK or an ABORT shows the host. It needs the right to send packets of RaadMap's own making. Ports --exclude-ports names are left out, and the option is refused when none is left.",
			apply: portList(func(o *Options) *setting[string] { return &o.SCTPDiscovery }),
		},
		{
			long: []string{"discovery-timestamp"}, short: []string{"PP"}, topic: topicDiscovery,
			help:  "Find hosts by an ICMP timestamp request, which some hosts that filter echo requests still answer. IPv4 only: IPv6 has no such request. It needs the right to send packets of RaadMap's own making.",
			apply: on(func(o *Options) *bool { return &o.TimestampDiscovery }),
		},
		{
			long: []string{"discovery-mask"}, short: []string{"PM"}, topic: topicDiscovery,
			help:  "Find hosts by an ICMP address mask request (RFC 950). Few hosts answer one today; it finds the old and the oddly set up. IPv4 only. It needs the right to send packets of RaadMap's own making.",
			apply: on(func(o *Options) *bool { return &o.MaskDiscovery }),
		},
	}
}

// localDiscoverySpecs are the options for discovery on the networks this
// machine is directly attached to.
func localDiscoverySpecs() []*spec {
	return []*spec{
		{
			long: []string{"local-network"}, topic: topicDiscovery,
			help:  "Find the devices on the networks this machine is directly attached to and stop: no port is scanned. With no target it covers every attached network in a private or link-local range and asks the IPv6 all-nodes group of each; targets narrow it to the addresses named. Each pass sends an address one datagram or one connection attempt, and the hardware address the operating system then resolves shows a device even when it filters every port. It needs no special privileges.",
			apply: on(func(o *Options) *bool { return &o.LocalNetwork }),
		},
		{
			long: []string{"discovery-neighbours"}, short: []string{"PR"}, topic: topicDiscovery,
			help:  "Find hosts on attached networks through the neighbour table: each address is sent one empty datagram, and the hardware address the operating system then resolves shows the device. Named without -PS, it takes the place of the connection attempts of host discovery. Without this option the table is still read, after the connection attempts.",
			apply: on(func(o *Options) *bool { return &o.NeighbourDiscovery }),
		},
		{
			long: []string{"discovery-echo"}, short: []string{"PE"}, topic: topicDiscovery,
			help:  "Find hosts by an ICMP echo request. To a host on an attached network it is sent through the socket an unprivileged program may open, and refused, with the reason, where the system does not allow that; to any other target it is a packet of RaadMap's own making, which needs the right to send those. Named without -PS, it takes the place of the connection attempts of host discovery. Without this option an echo request is still sent to hosts on attached networks where the system allows it, after the connection attempts.",
			apply: on(func(o *Options) *bool { return &o.EchoDiscovery }),
		},
		{
			long: []string{"interface"}, short: []string{"e"}, kind: value, arg: "NAME", topic: topicDiscovery,
			help: "Keep local network discovery to the network of the interface NAME, as the system names it: en0 or eth0, say, and lo0 or lo for the loopback interface. It chooses where discovery looks, not how a connection travels: the operating system routes each one.",
			def:  "every attached network",
			apply: func(o *Options, v string) error {
				o.Interface = v
				return nil
			},
		},
		{
			long: []string{"discovery-passes"}, kind: value, arg: "N", topic: topicDiscovery,
			help:  "How many times local network discovery goes over the addresses that have not answered. Each pass sends an address one datagram or one connection attempt.",
			def:   "1; 2 with -PR, -PE or -local-network",
			apply: number(func(o *Options) *setting[int] { return &o.DiscoveryPasses }, 1, scan.MaxDiscoveryPasses),
		},
	}
}

// nameSpecs are the options for the names addresses resolve back to.
func nameSpecs() []*spec {
	return []*spec{
		{
			long: []string{"no-reverse"}, short: []string{"n"}, topic: topicDiscovery,
			help:  "Never look up the names addresses resolve back to.",
			apply: choose(func(o *Options) { o.Reverse.set(scan.ReverseOff) }),
		},
		{
			long: []string{"reverse-always"}, short: []string{"R"}, topic: topicDiscovery,
			help:  "Look up the name of every target address, not only of hosts that are up.",
			apply: choose(func(o *Options) { o.Reverse.set(scan.ReverseAll) }),
		},
		{
			long: []string{"system-dns"}, topic: topicDiscovery,
			help:  "Resolve names with the operating system's resolver. This is the default; the option states it, and cannot be combined with -dns-servers.",
			def:   "on",
			apply: choose(func(o *Options) { o.SystemDNS = true }),
		},
		{
			long: []string{"dns-servers"}, kind: value, arg: "LIST", topic: topicDiscovery,
			help:  "Resolve names through these DNS servers instead of the operating system's resolver: the host names given as targets and exclusions, and the names addresses resolve back to. LIST is one or more IP addresses separated by commas; each server is asked on port 53, and the next one only when the one before gave no usable answer. A name is asked exactly as it is written: no search list is tried and no hosts file is read, because both belong to the operating system's resolver.",
			apply: dnsServers,
		},
		{
			long: []string{"reverse-timeout"}, kind: value, arg: "TIME", topic: topicDiscovery,
			help:  "Longest wait for one reverse name lookup.",
			def:   scan.DefaultReverseTimeout.String(),
			apply: span(func(o *Options) *setting[time.Duration] { return &o.ReverseTimeout }, false),
		},
	}
}

// dnsServers reads the list of -dns-servers. Each entry must be an IP
// address: a server named by a host name would itself need a resolver.
func dnsServers(o *Options, v string) error {
	for _, word := range strings.Split(v, ",") {
		word = strings.TrimSpace(word)
		if word == "" {
			continue
		}
		addr, err := netip.ParseAddr(word)
		if err != nil {
			return fmt.Errorf("%s is not an IP address; name each DNS server by its address, for a name would itself need a resolver", output.EchoQuoted(word))
		}
		o.DNSServers = append(o.DNSServers, addr)
	}
	if len(o.DNSServers) == 0 {
		return errors.New("names no DNS server")
	}
	return nil
}

// defaultMaxTargets is the default for -max-targets.
const defaultMaxTargets = targets.MaxAddresses
