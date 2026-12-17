package ports

// The UDP port sets are RaadMap's own selection, made the way the TCP sets
// in sets.go are: every entry is a port registered with IANA for the named
// service over UDP (the IANA Service Name and Transport Protocol Port Number
// Registry, RFC 6335) or, where marked "practice", a port a product
// documents as its default. None of it is derived from another scanner's
// port-frequency data.
//
// udpRanked is in order from the service RaadMap expects to find listening
// most often to the one it expects least often. The order is an editorial
// judgement of ours about how widely each service is deployed: naming, time
// and management first, then tunnels, voice and file services, then the
// protocols of routers and industrial equipment and the legacy services. It
// will be replaced by counts from RaadMap's own scans once enough of those
// exist.
var udpRanked = []knownPort{
	// Naming, time and management: what almost every network runs.
	{53, "domain"}, {123, "ntp"}, {161, "snmp"}, {137, "netbios-ns"},
	{5353, "mdns"}, {1900, "ssdp"}, {67, "bootps"},
	// Tunnels and file transfer at the edge of a network.
	{500, "isakmp"}, {4500, "ipsec-nat-t"}, {69, "tftp"}, {514, "syslog"},
	{111, "sunrpc"}, {138, "netbios-dgm"},
	{443, "https"}, // HTTP/3 runs over QUIC on UDP port 443 (RFC 9114).
	{5060, "sip"}, {1194, "openvpn"}, {51820, "practice: WireGuard"},
	{3478, "stun"}, {162, "snmptrap"}, {68, "bootpc"},
	// File services, directory and authentication.
	{2049, "nfs"}, {88, "kerberos"}, {389, "ldap"}, {1812, "radius"},
	{1813, "radius-acct"},
	// Discovery on the local network and database browsers.
	{5355, "llmnr"}, {3702, "ws-discovery"}, {1434, "ms-sql-m"},
	{623, "asf-rmcp"}, {11211, "memcache"}, {520, "router"}, {1701, "l2tp"},
	{631, "ipp"}, {5683, "coap"}, {3389, "ms-wbt-server"}, {464, "kpasswd"},
	{135, "epmap"}, {445, "microsoft-ds"}, {546, "dhcpv6-client"},
	{547, "dhcpv6-server"}, {5351, "nat-pmp"},
	{1645, "practice: RADIUS authentication before port 1812 was registered"},
	{1646, "practice: RADIUS accounting before port 1813 was registered"},
	{49, "tacacs"}, {853, "domain-s"}, {5349, "stuns"},
	// Overlay networks, mobile cores and routing.
	{4789, "vxlan"}, {6081, "geneve"}, {8472, "otv"}, {2152, "gtp-user"},
	{2123, "gtp-control"}, {3784, "bfd-control"}, {646, "ldp"}, {1985, "hsrp"},
	{521, "ripng"},
	// Flow and metrics collectors.
	{2055, "practice: NetFlow export"}, {6343, "sflow"}, {4739, "ipfix"},
	{8125, "practice: StatsD metrics"},
	// Voice, media and wireless control.
	{5004, "avt-profile-1"}, {5005, "avt-profile-2"}, {1719, "h323gatestat"},
	{1718, "h323gatedisc"}, {2427, "mgcp-gateway"}, {2727, "mgcp-callagent"},
	{5246, "capwap-control"}, {5247, "capwap-data"},
	// Service location and remote desktops.
	{427, "svrloc"}, {177, "xdmcp"}, {3283, "net-assistant"},
	{5632, "pcanywherestat"}, {1604, "icabrowser"}, {7000, "afs3-fileserver"},
	{7001, "afs3-callback"},
	// Building and industrial control.
	{47808, "bacnet"}, {44818, "EtherNet-IP-2"}, {2222, "EtherNet-IP-1"},
	{20000, "dnp"}, {5684, "coaps"},
	// Transition and diagnostics.
	{3544, "teredo"}, {33434, "traceroute"},
	// The small services of RFC 862 to 868 and the BSD daemons.
	{7, "echo"}, {9, "discard"}, {13, "daytime"}, {17, "qotd"}, {19, "chargen"},
	{37, "time"}, {513, "who"}, {517, "talk"}, {518, "ntalk"}, {512, "biff"},
	{525, "timed"}, {749, "kerberos-adm"}, {10080, "amanda"},
	// Defaults that products document for themselves.
	{27015, "practice: game server queries"}, {19132, "practice: game server"},
	{6881, "practice: BitTorrent distributed hash table"},
	{9987, "practice: voice chat server"},
	{10001, "practice: wireless equipment discovery"}, {5093, "sentinel-lm"},
}

// DefaultUDPCount is how many UDP ports a UDP scan tries when no port is
// named: the first hundred of RaadMap's ranking. A UDP scan is slow (see
// docs/PERFORMANCE.md), so its default is a tenth of the TCP default.
const DefaultUDPCount = 100

// rankedUDP returns every UDP port from most to least commonly found, by
// RaadMap's ranking: the ranked first hundred, the remaining System Ports
// in ascending order (RFC 6335 section 6), then every other port in
// ascending order.
func rankedUDP() []int {
	out := make([]int, 0, MaxPort)
	seen := make([]bool, MaxPort+1)
	add := func(p int) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, kp := range udpRanked {
		add(kp.Port)
	}
	for p := MinPort; p <= MaxPort; p++ {
		add(p)
	}
	return out
}

// TopUDP returns the n most commonly found UDP ports by RaadMap's ranking,
// in ascending order. n below 1 gives no ports; n above MaxPort gives every
// port.
func TopUDP(n int) []int {
	if n < 1 {
		return nil
	}
	return sortedUnique(rankedUDP()[:min(n, MaxPort)])
}

// ReasonUDP explains why a UDP port is in RaadMap's first hundred: the
// service registered for it, or the practice that puts it there. It returns
// "" for a port outside the hundred.
func ReasonUDP(port int) string {
	for _, kp := range udpRanked {
		if kp.Port == port {
			return kp.Reason
		}
	}
	return ""
}

// practiceMark begins the reason of a port listed for a product's documented
// default and not for an IANA registration.
const practiceMark = "practice:"

// ServiceUDP returns the IANA service name of a UDP port in RaadMap's first
// hundred, for a guess from the port number. It reports false for a port
// outside the hundred and for one listed by practice, which has no
// registered name to offer.
func ServiceUDP(port int) (string, bool) {
	reason := ReasonUDP(port)
	if reason == "" || len(reason) >= len(practiceMark) && reason[:len(practiceMark)] == practiceMark {
		return "", false
	}
	return reason, true
}
