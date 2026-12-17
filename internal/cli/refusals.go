package cli

// What RaadMap supports in place of a spelling it refuses.
const (
	insteadDiscovery = "Host discovery uses TCP connections or SYNs (-PS, -discovery-ports), ACKs (-PA), UDP datagrams (-PU), SCTP INITs (-PY), ICMP echo, timestamp and address mask requests (-PE, -PP, -PM) and, on attached networks, the neighbour table (-PR); -Pn skips it"
	insteadStated    = "RaadMap reports the operating system a service itself states, in each record's \"os\" field and each host's \"os\" list"
	insteadRate      = "Use -rate, -min-rate, -max-scan-delay, -timeout and -retries, or a timing template (-T0 to -T5)"
)

// refusals are the spellings RaadMap recognises and does not support; each
// is refused with a message, never silently ignored.
var refusals = []refusal{
	{short: []string{"O"}, long: []string{"osscan-guess", "osscan-limit", "fuzzy", "max-os-tries"}, instead: insteadStated},
	{short: []string{"sC"}, long: []string{"script", "script-args", "script-args-file", "script-help", "script-trace", "script-updatedb"}},
	{short: []string{"sZ"}},
	{short: []string{"sR"}},
	{short: []string{"PO"}, long: []string{"send-eth", "send-ip", "discovery-ignore-rst"}, instead: insteadDiscovery},
	{long: []string{"disable-arp-ping"}},
	{long: []string{"defeat-rst-ratelimit", "defeat-icmp-ratelimit", "nsock-engine", "script-timeout"}, instead: insteadRate},
	{short: []string{"oS", "oM"}},
	{long: []string{"privileged"}},
	{long: []string{"datadir", "servicedb", "versiondb", "port-ratio", "allports"}},
	{short: []string{"iR"}},
	{short: []string{"D"}},
	{short: []string{"S"}, long: []string{"spoof-mac"}},
	{short: []string{"g"}, long: []string{"source-port"}},
	{short: []string{"f"}, long: []string{"mtu"}},
	{long: []string{"data", "data-string", "data-length", "ip-options", "ttl", "badsum", "adler32", "scanflags"}},
	{short: []string{"sN", "sF", "sX"}},
	{short: []string{"sI"}},
	{short: []string{"b"}},
	{long: []string{"proxies", "proxy"}},
	{long: []string{"randomize-hosts"}},
}
