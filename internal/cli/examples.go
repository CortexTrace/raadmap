package cli

// examples gives one command line for each option, keyed by the option's
// first spelling, without the program name. An error about an option ends
// with its example and the reference documentation prints every one. A
// test runs each through the parser and checks that it names only this
// machine, so an example can never go stale or point at someone else's
// host.
var examples = map[string]string{
	// Targets.
	"targets":      "--targets 127.0.0.1,::1",
	"targets-file": "-iL hosts.txt",
	"exclude":      "--exclude 127.0.0.2 127.0.0.0/30",
	"exclude-file": "--exclude-file skip.txt 127.0.0.0/30",
	"max-targets":  "--max-targets 8 127.0.0.0/29",
	"ipv6":         "-6 localhost",
	"ipv4":         "-4 localhost",
	"list-targets": "-sL 127.0.0.0/30",

	// Ports.
	"ports":         "-p 22,80,8000-8100 127.0.0.1",
	"top-ports":     "--top-ports 50 127.0.0.1",
	"fast":          "-F 127.0.0.1",
	"exclude-ports": "-p 1-1024 --exclude-ports 25,110 127.0.0.1",
	"in-order":      "-r 127.0.0.1",

	// Host discovery.
	"skip-discovery":   "-Pn 127.0.0.1",
	"discovery-only":   "-sn 127.0.0.0/30",
	"discovery-ports":  "--discovery-ports 22,3389 127.0.0.0/30",
	"PS":               "-PS22,3389 127.0.0.0/30",
	"local-network":    "--local-network 127.0.0.0/30",
	"interface":        "--local-network -e lo0 127.0.0.1",
	"discovery-echo":   "-sn -PE 127.0.0.1",
	"discovery-passes": "--local-network --discovery-passes 3 127.0.0.0/30",

	"discovery-neighbours": "-sn -PR 127.0.0.1",
	"PA":                   "-sn -PA80,443 127.0.0.1",
	"PU":                   "-sn -PU53,161 127.0.0.1",
	"PY":                   "-sn -PY 127.0.0.1",
	"discovery-timestamp":  "-sn -PP 127.0.0.1",
	"discovery-mask":       "-sn -PM 127.0.0.1",
	"no-reverse":           "-n 127.0.0.1",
	"reverse-always":       "-R 127.0.0.0/30",
	"system-dns":           "--system-dns localhost",
	"dns-servers":          "--dns-servers 127.0.0.1 localhost",
	"reverse-timeout":      "--reverse-timeout 500ms 127.0.0.1",

	// Scanning and service identification.
	"connect":           "-sT 127.0.0.1",
	"syn":               "-sS -p 22,80,443 127.0.0.1",
	"udp":               "-sU -p 53,123,161 127.0.0.1",
	"ack":               "-sA -p 22,80,443 127.0.0.1",
	"window":            "-sW -p 22,80,443 127.0.0.1",
	"fin-ack":           "-sM -p 22,80,443 127.0.0.1",
	"sctp":              "-sY -p 2905,3868 127.0.0.1",
	"ip-protocols":      "-sO -p 1,6,17,132 127.0.0.1",
	"traceroute":        "--traceroute -p 22,80 127.0.0.1",
	"identify":          "-sV -p 22,80,443 127.0.0.1",
	"depth":             "--depth full -p 22,80,443 127.0.0.1",
	"version-light":     "--version-light 127.0.0.1",
	"version-all":       "--version-all -p 80,443 127.0.0.1",
	"version-intensity": "--version-intensity 2 127.0.0.1",
	"all-detail":        "-A -p 22,80,443 127.0.0.1",
	"user-agent":        "--user-agent lab-scan/1.0 127.0.0.1",
	"db":                "--db ./fingerprints 127.0.0.1",
	"unprivileged":      "--unprivileged 127.0.0.1",

	"no-capability-questions": "--no-capability-questions -p 21,25,110,143 127.0.0.1",
	"probe-fragile-ports":     "--probe-fragile-ports -p 502 127.0.0.1",
	"version-trace":           "--version-trace -p 22 127.0.0.1",

	// Timing and speed.
	"timing":               "-T4 127.0.0.1",
	"rate":                 "--rate 500 127.0.0.1",
	"min-rate":             "--rate 1000 --min-rate 200 127.0.0.1",
	"scan-delay":           "--scan-delay 50ms 127.0.0.1",
	"concurrency":          "--concurrency 100 127.0.0.1",
	"min-concurrency":      "--min-concurrency 200 127.0.0.1",
	"identify-concurrency": "--identify-concurrency 10 127.0.0.1",
	"timeout":              "--timeout 800ms 127.0.0.1",
	"initial-rtt-timeout":  "--initial-rtt-timeout 500ms 127.0.0.1",
	"min-rtt-timeout":      "--min-rtt-timeout 50ms 127.0.0.1",
	"max-scan-delay":       "--max-scan-delay 100ms 127.0.0.1",
	"retries":              "--retries 3 127.0.0.1",
	"retry-sample":         "--retries 2 --retry-sample 32 127.0.0.1",
	"host-timeout":         "--host-timeout 5m 127.0.0.0/30",
	"probe-timeout":        "--probe-timeout 5s 127.0.0.1",
	"greeting-wait":        "--greeting-wait 1s 127.0.0.1",
	"port-budget":          "--port-budget 10s 127.0.0.1",
	"host-group":           "--host-group 4 127.0.0.0/29",
	"min-hostgroup":        "--min-hostgroup 8 127.0.0.0/29",

	// Output.
	"output-text":    "-oN scan.txt 127.0.0.1",
	"output-xml":     "-oX scan.xml 127.0.0.1",
	"output-grep":    "-oG scan.grep 127.0.0.1",
	"output-jsonl":   "-oJ scan.jsonl 127.0.0.1",
	"output-html":    "-oH scan.html 127.0.0.1",
	"output-all":     "-oA scan 127.0.0.1",
	"append-output":  "--append-output -oN scan.txt 127.0.0.1",
	"resume":         "--resume scan.jsonl",
	"stylesheet":     "--stylesheet raadmap.xsl -oX scan.xml 127.0.0.1",
	"webxml":         "--webxml -oX scan.xml 127.0.0.1",
	"no-stylesheet":  "--no-stylesheet -oX scan.xml 127.0.0.1",
	"noninteractive": "--noninteractive 127.0.0.1",
	"open":           "--open 127.0.0.1",
	"show-closed":    "-p 1-100 --show-closed 127.0.0.1",
	"show-filtered":  "--show-filtered 127.0.0.1",
	"show-all":       "-p 20-25 --show-all 127.0.0.1",
	"no-vuln":        "--no-vuln -oJ - 127.0.0.1",
	"vuln-limit":     "--vuln-limit 0 -oJ scan.jsonl 127.0.0.1",
	"reason":         "--reason 127.0.0.1",
	"color":          "--color never 127.0.0.1",
	"packet-trace":   "--packet-trace -p 80 127.0.0.1",
	"verbose":        "-vv 127.0.0.1",
	"debug":          "-d -p 22 127.0.0.1",
	"quiet":          "-q -oJ scan.jsonl 127.0.0.1",
	"stats-every":    "-p- --stats-every 10s 127.0.0.1",

	// Other.
	"iflist":  "--iflist",
	"version": "--version",
	"help":    "-h",
}

// primary returns an option's first spelling: its own long name, or its
// letter form when it has no long name.
func (s *spec) primary() string {
	if len(s.long) > 0 {
		return s.long[0]
	}
	return s.short[0]
}

// exampleOf returns the example command line for an option, with the
// program name.
func exampleOf(s *spec) string {
	return programName + " " + examples[s.primary()]
}

// programName is the name the program is run by.
const programName = "raadmap"
