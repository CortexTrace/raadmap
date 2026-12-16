package cli

// What RaadMap offers in place of something it refuses.
const (
	insteadConnect   = "RaadMap scans by ordinary TCP connection (-sT), which needs no special privileges"
	insteadDiscovery = "Host discovery uses ordinary TCP connections (-PS, -discovery-ports) and, on attached networks, the neighbour table and an echo request (-PR, -PE); -Pn skips it"
	insteadLocal     = "Local network discovery (-local-network, -PR, -PE) needs no special privileges"
	insteadStated    = "RaadMap reports the operating system a service itself states, in each record's \"os\" field and each host's \"os\" list"
	insteadRate      = "Use -rate, -min-rate, -timeout and -retries, or a timing template (-T0 to -T5)"
)

// refusals are the spellings RaadMap recognises and will not serve. Each
// is refused with its reason; none is ever silently ignored.
//
// The list has three kinds. "planned" is what RaadMap means to have and
// does not yet. "absent" is what it does not have and makes no promise of,
// mostly because it needs packets built by hand where RaadMap opens
// ordinary connections. "hiding" is every option whose purpose is to keep a
// scan from being seen or traced by the people defending a network: those
// are outside what RaadMap is for and will not be added.
var refusals = []refusal{
	// Not implemented yet.
	{short: []string{"sS"}, class: planned, what: "half-open (SYN) scanning", instead: insteadConnect},
	{short: []string{"sU"}, class: planned, what: "UDP scanning"},
	{short: []string{"O"}, long: []string{"osscan-guess", "osscan-limit", "fuzzy", "max-os-tries"}, class: planned,
		what: "operating system detection by network stack", instead: insteadStated},
	{short: []string{"sC"}, long: []string{"script", "script-args", "script-args-file", "script-help", "script-trace", "script-updatedb"},
		class: planned, what: "scripts"},
	{long: []string{"privileged"}, class: planned, what: "modes that need special privileges", instead: insteadLocal},

	// Not available.
	{short: []string{"sA", "sW", "sM"}, class: absent, what: "scans built from hand-made TCP packets", instead: insteadConnect},
	{short: []string{"sO"}, class: absent, what: "IP protocol scanning"},
	{short: []string{"sY", "sZ"}, class: absent, what: "SCTP scanning"},
	{short: []string{"sR"}, class: absent, what: "a separate RPC scan; services are identified with -sV"},
	{short: []string{"PP", "PM"}, class: absent, what: "host discovery by ICMP timestamp or address mask request", instead: insteadDiscovery},
	{short: []string{"PA", "PU", "PY", "PO"}, long: []string{"send-eth", "send-ip", "discovery-ignore-rst"},
		class: absent, what: "host discovery with hand-made packets", instead: insteadDiscovery},
	{long: []string{"disable-arp-ping"}, class: absent,
		what: "a switch for the neighbour table alone; name the methods you want with -PS, -PE and -PR, or skip host discovery with -Pn"},
	{long: []string{"traceroute"}, class: absent, what: "route tracing"},
	{long: []string{"dns-servers"}, class: absent, what: "a choice of resolver; names are resolved by the operating system's resolver"},
	{long: []string{"min-rtt-timeout", "initial-rtt-timeout"}, class: absent,
		what: "an adaptive wait for each answer; it waits a fixed time set with -timeout"},
	{long: []string{"max-scan-delay", "defeat-rst-ratelimit", "defeat-icmp-ratelimit", "nsock-engine", "script-timeout"}, class: absent,
		what: "this pacing control", instead: insteadRate},
	{long: []string{"resume", "append-output"}, class: absent, what: "resuming or adding to an earlier results file; each run writes its files afresh"},
	{long: []string{"stylesheet", "webxml", "no-stylesheet"}, class: absent, what: "a stylesheet for its XML report"},
	{short: []string{"oS", "oM"}, class: absent, what: "this output format; it writes -oN, -oX, -oG and -oJ"},
	{long: []string{"packet-trace", "iflist", "datadir", "servicedb", "versiondb", "version-trace", "port-ratio", "noninteractive", "allports"},
		class: absent, what: "this option"},
	{short: []string{"iR"}, class: absent, what: "scanning addresses picked at random; it scans only the targets you name"},

	// Out of scope: hiding a scan.
	{short: []string{"D"}, class: hiding, what: "sending decoy scans from other addresses"},
	{short: []string{"S"}, long: []string{"spoof-mac"}, class: hiding, what: "forging the source of a scan"},
	{short: []string{"g"}, long: []string{"source-port"}, class: hiding, what: "forging the source port to slip past a filter"},
	{short: []string{"f"}, long: []string{"mtu"}, class: hiding, what: "splitting packets into fragments"},
	{long: []string{"data", "data-string", "data-length", "ip-options", "ttl", "badsum", "adler32", "scanflags"}, class: hiding,
		what: "altering packets by hand"},
	{short: []string{"sN", "sF", "sX"}, class: hiding, what: "sending packets no ordinary client sends"},
	{short: []string{"sI"}, class: hiding, what: "scanning through an unwitting third machine"},
	{short: []string{"b"}, class: hiding, what: "bouncing a scan through someone else's FTP server"},
	{long: []string{"proxies", "proxy"}, class: hiding, what: "relaying a scan through other machines"},
	{long: []string{"randomize-hosts"}, class: hiding, what: "shuffling the order of hosts"},
}
