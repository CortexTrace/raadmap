package cli

// What RaadMap offers in place of something it refuses.
const (
	insteadDiscovery = "Host discovery uses TCP connections or SYNs (-PS, -discovery-ports), ACKs (-PA), UDP datagrams (-PU), SCTP INITs (-PY), ICMP echo, timestamp and address mask requests (-PE, -PP, -PM) and, on attached networks, the neighbour table (-PR); -Pn skips it"
	insteadStated    = "RaadMap reports the operating system a service itself states, in each record's \"os\" field and each host's \"os\" list"
	insteadRate      = "Use -rate, -min-rate, -max-scan-delay, -timeout and -retries, or a timing template (-T0 to -T5)"
)

// refusals are the spellings RaadMap recognises and will not serve. Each
// is refused with its reason; none is ever silently ignored.
//
// The list has three kinds. "planned" is what RaadMap means to have and
// does not yet. "absent" is what it does not have and makes no promise of,
// mostly because it needs kinds of packet RaadMap does not build. "hiding" is every option whose purpose is to keep a
// scan from being seen or traced by the people defending a network: those
// are outside what RaadMap is for and will not be added.
var refusals = []refusal{
	// Not implemented yet.
	{short: []string{"O"}, long: []string{"osscan-guess", "osscan-limit", "fuzzy", "max-os-tries"}, class: planned,
		what: "operating system detection by network stack", instead: insteadStated},
	{short: []string{"sC"}, long: []string{"script", "script-args", "script-args-file", "script-help", "script-trace", "script-updatedb"},
		class: planned, what: "scripts"},

	// Not available.
	{short: []string{"sZ"}, class: absent, what: "an SCTP scan by COOKIE ECHO; SCTP ports are scanned by INIT with -sY"},
	{short: []string{"sR"}, class: absent, what: "a separate RPC scan; services are identified with -sV"},
	{short: []string{"PO"}, long: []string{"send-eth", "send-ip", "discovery-ignore-rst"},
		class: absent, what: "this way of host discovery", instead: insteadDiscovery},
	{long: []string{"disable-arp-ping"}, class: absent,
		what: "a switch for the neighbour table alone; name the methods you want with -PS, -PE and -PR, or skip host discovery with -Pn"},
	{long: []string{"defeat-rst-ratelimit", "defeat-icmp-ratelimit", "nsock-engine", "script-timeout"}, class: absent,
		what: "this pacing control", instead: insteadRate},
	{short: []string{"oS", "oM"}, class: absent, what: "this output format; it writes -oN, -oX, -oG, -oJ and -oH"},
	{long: []string{"privileged"}, class: absent,
		what: "a way to be told it has privileges; a scan that sends packets of RaadMap's own making (-sS, say) finds out by opening the sockets it needs, and says what is missing when it cannot"},
	{long: []string{"datadir", "servicedb", "versiondb", "port-ratio", "allports"},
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
