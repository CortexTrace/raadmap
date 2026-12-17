package cli

// This file holds the words of every note a plan gives the operator before
// the scan starts: a setting that was adjusted, an option that has no
// effect here, a network that is left out.
//
// Each sentence of a note begins with a word of RaadMap's own and never
// with a value. A note is printed on a line of its own, where its first
// word is given a capital letter, and an option, an address or a number in
// the place of that word is not a word. So an option is named after "The
// option", and a count comes after the words that say what is counted. A
// note is added with Plan.Notef from a constant of this file and in no
// other way; a test reads this file and holds every constant to the rule
// (see internal/notetest).
const (
	// networksUnlistedNote takes the reason the networks could not be
	// listed.
	networksUnlistedNote = "The networks this machine is attached to could not be listed (%v); hosts are found by connection alone."
	// publicNetworkNote takes a network of public addresses, and then its
	// block as the operator would name it.
	publicNetworkNote = "The network %s is not in a private range, so it is not swept unless you name it: add %s as a target."
	// localOptionsIdleNote takes the options of local network discovery
	// the operator gave, and "has" or "have" to agree with their number.
	localOptionsIdleNote = "Host discovery is skipped with -Pn, so %s %s no effect."
	// rateRaisedNote takes the rate of the timing template, the number of
	// the template and the rate the run is raised to.
	rateRaisedNote = "The rate is raised from the %d a second of timing template %d to %d, to meet --min-rate."
	// nothingToIdentifyNote takes the option that made the run scan no
	// port.
	nothingToIdentifyNote = "Service identification has nothing to work on with %s: no port is scanned."
	// capabilityQuestionsIdleNote is for a run that switched the
	// capability questions off and identifies no service anyway.
	capabilityQuestionsIdleNote = "The option --no-capability-questions has no effect with --identify=false: no service is asked anything."
	// fixedPortsMovedNote is for an IP protocol scan or a route trace whose
	// usual ports --exclude-ports excludes. It takes the TCP, UDP and SCTP
	// ports they send to instead.
	fixedPortsMovedNote = "The IP protocol scan and the route trace send to TCP port %d, UDP port %d and SCTP port %d, " +
		"the first ports above their usual 80 and 33434 that --exclude-ports leaves in."
	// fragilePortsIdleNote is printed when --probe-fragile-ports is given
	// with identification off, where no probe is sent to any port.
	fragilePortsIdleNote = "The option --probe-fragile-ports has no effect with --identify=false: no service is asked anything."
	// everythingNote is printed when -A is given, so the run says what the
	// option turns on rather than leave people to assume.
	everythingNote = "The option -A turns on every detail RaadMap has: identification at full depth and the reason for each state. " +
		"Route tracing is asked for with --traceroute."
	// protocolsAllNote is for a run that gave -p beside -sO and another
	// kind of scan: -p names the ports, and the protocol scan tries every
	// number.
	protocolsAllNote = "The option -p names ports when -sO is given beside another kind of scan, so the IP protocol scan tries all 256 protocol numbers."
	// probesIdleNote takes the methods of host discovery by packet the
	// operator gave and "has" or "have" to agree with their number.
	probesIdleNote = "Host discovery is skipped with -Pn, so %s %s no effect."
	// ipv4OnlyProbesNote takes the IPv4-only methods named and "asks" or
	// "ask" to agree with their number.
	ipv4OnlyProbesNote = "The request of %s %s IPv4 hosts alone, since IPv6 has none; an IPv6 target is found by the other methods named or not at all."
	// udpDiscoveryAddedNote is for a UDP scan that named no method of host
	// discovery and so has a UDP datagram added to them.
	udpDiscoveryAddedNote = "Host discovery sends each target a UDP datagram to port 33434 as well, since this run scans UDP ports alone: a host that answers on UDP and filters TCP is then not taken to be down."
	// noVulnIdleNote is for a run that switched matching off and
	// identifies no service anyway.
	noVulnIdleNote = "The option --no-vuln has no effect here: no service is identified, so there is no product to look up."
	// vulnLimitIdleNote is for a run that set the limit on the
	// vulnerabilities listed for one port and matches none.
	vulnLimitIdleNote = "The option --vuln-limit has no effect here: vulnerabilities are not matched."
	// discoveryPortsIdleNote is for a run that named discovery ports and
	// skips host discovery.
	discoveryPortsIdleNote = "The option --discovery-ports has no effect with -Pn: host discovery is skipped."
	// concurrencyLimitedNote takes the number of connection attempts the
	// run is held to, the number it wanted and the number of sockets this
	// machine allows it.
	concurrencyLimitedNote = "Connection attempts in flight are limited to %d, not %d: this machine allows the scan %d open sockets. " +
		"Against ports that never answer the scan may run below the rate asked for; raise the limit on open files (ulimit -n) to lift this."
	// scanDelayCappedNote takes the delay asked for, the pace it stands
	// for and the rate of the run.
	scanDelayCappedNote = "The option --max-scan-delay %s asks for a pace of at least %d connections a second, above the rate of %d: " +
		"the pace is held at the rate and is never slowed."
	// stylesheetIdleNote takes the option that named a stylesheet.
	stylesheetIdleNote = "The option %s has no effect here: no XML report is written (-oX)."
	// appendIdleNote is for a run that asked to add to its results files
	// and writes none.
	appendIdleNote = "The option --append-output has no effect here: no results file is written."
	// versionTraceIdleNote takes the option that made the run scan no port.
	versionTraceIdleNote = "The option --version-trace has no effect with %s: no service is identified."
)
