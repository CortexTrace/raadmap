package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/scan"
)

// Bounds on numbers given on the command line.
const (
	// maxConcurrencyFlag is the most attempts in flight a person may ask
	// for; the machine's limit on open files usually bites first.
	maxConcurrencyFlag = 65536
	// maxHostGroup is the largest host group.
	maxHostGroup = 65536
	// maxRetrySample is the largest retry sample.
	maxRetrySample = 65535
)

// identifySpecs are the options that choose the scan and how far service
// identification goes.
func identifySpecs() []*spec {
	return []*spec{
		{
			long: []string{"connect"}, short: []string{"sT"}, topic: topicIdentify,
			help:  "Scan TCP ports by opening an ordinary connection to each, which needs no special privileges. It is what RaadMap does when no kind of scan is named; give it beside -sU to scan TCP and UDP ports in one run.",
			def:   "on, unless another TCP scan is named, or -sU, -sY or -sO without one",
			apply: choose(func(o *Options) { o.Connect = true }),
		},
		{
			long: []string{"syn"}, short: []string{"sS"}, topic: topicIdentify,
			help:  "Scan TCP ports half-open: send each port the first segment of a connection (a SYN) and read the answer, without completing the connection. A SYN-ACK means open, and RaadMap answers it with a reset so the port keeps nothing waiting; a reset means closed; no answer after the retries, or an ICMP unreachable report, means filtered. Host discovery by port sends a SYN too. It needs the right to send and read packets of RaadMap's own making: root, or on Linux the capability to open raw sockets. Without it RaadMap stops before sending anything and says what is needed; it never falls back to another kind of scan. Services are identified afterwards by ordinary connection, as always. Give it beside -sU to scan TCP ports half-open and UDP ports in one run. It is not offered on Windows.",
			apply: choose(func(o *Options) { o.SYN = true }),
		},
		{
			long: []string{"ack"}, short: []string{"sA"}, topic: topicIdentify,
			help:  "Send each TCP port a segment that acknowledges data no connection sent (an ACK) and read the answer. Every TCP port, open or closed, answers it with a reset, so this scan does not say which ports are open: it says which ones a filter lets through. A reset makes the port unfiltered; no answer, or an ICMP unreachable report, makes it filtered. It is for mapping a firewall's rules. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.",
			apply: choose(func(o *Options) { o.ACK = true }),
		},
		{
			long: []string{"window"}, short: []string{"sW"}, topic: topicIdentify,
			help:  "Send the ACK of -sA and read the receive window of the reset that answers. A few systems offer a window in the reset of a listening port and none in that of a closed one, and there a window makes the port open and none closed. Most systems offer none in either, and on them every port this scan reaches reads closed: trust it only where a known open port reads open. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.",
			apply: choose(func(o *Options) { o.Window = true }),
		},
		{
			long: []string{"fin-ack"}, short: []string{"sM"}, topic: topicIdentify,
			help:  "Send each TCP port a segment with FIN and ACK set. RFC 9293 has every port answer it with a reset, and most systems do, so on them every port reads closed; some systems derived from BSD drop it at a listening port instead, and there a port that does not answer is left between open and filtered. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.",
			apply: choose(func(o *Options) { o.Maimon = true }),
		},
		{
			long: []string{"sctp"}, short: []string{"sY"}, topic: topicIdentify,
			help:  "Scan SCTP ports by sending each an INIT, the first chunk of an association, and reading the answer (RFC 9260): an INIT-ACK means open, an ABORT closed, no answer after the retries or an ICMP unreachable report filtered. The port keeps no state for an INIT it answers, so nothing more is sent. Without -p it scans every port IANA registers for SCTP; S: marks SCTP ports in -p. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.",
			apply: on(func(o *Options) *bool { return &o.SCTP }),
		},
		{
			long: []string{"ip-protocols"}, short: []string{"sO"}, topic: topicIdentify,
			help:  "Find which protocols on top of IP a host speaks, by protocol number. ICMP, TCP, UDP and SCTP are sent a message the host answers when it speaks the protocol; every other protocol a packet with nothing in it. A protocol is open when the host answers in it, closed when the host reports it unreachable, filtered on another unreachable report, and left between open and filtered when nothing comes back. Without -p, or beside another kind of scan, it tries all 256 numbers; given alone, -p names protocol numbers from 0 to 255. Each is named from the IANA registry. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.",
			apply: on(func(o *Options) *bool { return &o.Protocols }),
		},
		{
			long: []string{"traceroute"}, topic: topicIdentify,
			help:  "After the scan, trace the route to each host that is up, hop by hop: a probe leaves with a time to live of one, then two and so on, each router where it runs out answers, and the host itself answers last. The probe is one the scan learnt the host answers, sent as it was answered: a SYN to a TCP port that answered one, an ACK or a FIN with ACK to a port that answered only that, an INIT to an SCTP port, a datagram to a closed UDP port, an echo request, the probe that found the host, or else a datagram to port 33434. Every report format shows the route. It needs the right to send packets of RaadMap's own making, and is not offered on Windows.",
			apply: on(func(o *Options) *bool { return &o.Traceroute }),
		},
		{
			long: []string{"udp"}, short: []string{"sU"}, topic: topicIdentify,
			help:  "Scan UDP ports, with ordinary sockets that need no special privileges. Each port is sent one request in the protocol its number suggests: it is open when it answers, closed when the host reports that nothing listens there, filtered when the network reports it unreachable, and left between open and filtered when nothing comes back, because silence is what both look like. With identification on, a silent port no request is written for is then asked in three protocols often found away from their usual ports (SNMPv3 discovery, DNS and STUN), one request at a time. Without -p the 100 most common UDP ports are scanned. Given alone it scans no TCP port; add -sT or -sS for both.",
			apply: on(func(o *Options) *bool { return &o.UDP }),
		},
		{
			long: []string{"identify"}, short: []string{"sV"}, topic: topicIdentify,
			help: "Identify the service, product and version behind each open port; -identify=false reports open ports only.",
			def:  "on",
			apply: func(o *Options, v string) error {
				b, err := parseSwitch(v)
				if err != nil {
					return err
				}
				o.Identify.set(b)
				return nil
			},
		},
		{
			long: []string{"depth"}, kind: value, arg: "DEPTH", topic: topicIdentify,
			help: "How far identification goes on each port: light (at most 5s a port), standard (stop at the first match) or full (send every probe, so a later answer can add a version an earlier one lacked).",
			def:  depthNameStandard,
			apply: func(o *Options, v string) error {
				d, err := parseDepth(v)
				if err != nil {
					return err
				}
				o.Depth.set(d)
				return nil
			},
		},
		{
			long: []string{"version-light"}, topic: topicIdentify,
			help:  "The same as -depth light.",
			apply: choose(func(o *Options) { o.Depth.set(DepthLight) }),
		},
		{
			long: []string{"version-all"}, topic: topicIdentify,
			help:  "The same as -depth full.",
			apply: choose(func(o *Options) { o.Depth.set(DepthFull) }),
		},
		{
			long: []string{"version-intensity"}, kind: value, arg: "0-9", topic: topicIdentify,
			help: "Depth on the 0 to 9 scale other tools use. RaadMap has three depths: 0 to 2 is light, 3 to 8 standard and 9 full.",
			apply: func(o *Options, v string) error {
				n, err := parseInt(v, intensityMin, intensityMax)
				if err != nil {
					return err
				}
				o.Depth.set(depthForIntensity(n))
				return nil
			},
		},
		{
			long: []string{"all-detail"}, short: []string{"A"}, topic: topicIdentify,
			help:  "Turn on every kind of detail RaadMap has: identification at full depth and the reason for each port's state. It does not add operating system detection by network stack or scripts, which RaadMap does not have, or route tracing, which is asked for with --traceroute.",
			apply: on(func(o *Options) *bool { return &o.Everything }),
		},
		{
			long: []string{"no-capability-questions"}, topic: topicIdentify,
			help:  "Send nothing on a connection a server opened with a greeting. By default a mail or file transfer server that greets is asked the one question its protocol defines for learning what it supports (EHLO for SMTP, FEAT for FTP, CAPA for POP3, CAPABILITY for IMAP) and is then told goodbye; none of the four needs a sign-in or changes anything on the server. With this option the greeting alone is recorded, and the extra information read from the reply is not reported.",
			apply: on(func(o *Options) *bool { return &o.NoCapabilityQuestions }),
		},
		{
			long: []string{"probe-fragile-ports"}, topic: topicIdentify,
			help:  "Send every probe to the ports industrial controllers and raw printers use (Modbus 502, S7 102, DNP3 20000, EtherNet/IP 44818, printing 9100 to 9107, BACnet/IP 47808 over UDP and the others listed in RESPONSIBLE_USE.md). By default such a port is only waited on for a greeting and asked in its own protocol, and such a UDP port is sent only its own requests, because a controller may stop on a request written for another protocol and a printer prints whatever arrives. Use it only where the devices are known to tolerate it.",
			apply: on(func(o *Options) *bool { return &o.ProbeFragilePorts }),
		},
		{
			long: []string{"version-trace"}, topic: topicIdentify,
			help:  fmt.Sprintf("Show on standard error, as it happens, every request identification sends to an open port and the answer it reads: the probe, the number of bytes and the first %d of them, with every byte that does not print written as an escape. It shows what a service was asked and what it said when an identification is not the one expected.", probe.TraceMaxBytes),
			apply: on(func(o *Options) *bool { return &o.VersionTrace }),
		},
		{
			long: []string{"user-agent"}, kind: value, arg: "TEXT", topic: topicIdentify,
			help:  "User-Agent sent with HTTP probes.",
			def:   "RaadMap/<version> (+https://github.com/CortexTrace/raadmap)",
			apply: func(o *Options, v string) error { o.UserAgent.set(v); return nil },
		},
		{
			long: []string{"db"}, kind: value, arg: "DIR", topic: topicIdentify,
			help:  "Load fingerprints from the directory DIR instead of the database built into the program.",
			apply: func(o *Options, v string) error { o.DBDir = v; return nil },
		},
		{
			long: []string{"unprivileged"}, topic: topicIdentify,
			help:  "Run without special privileges. RaadMap does unless something that sends packets of its own making is asked for (-sS, -sA, -sW, -sM, -sY, -sO, -PA, -PY, -PP, -PM, -PE to a target not on an attached network, --traceroute), so the option changes nothing by itself; given together with one of those it is a contradiction and is refused.",
			def:   "on",
			apply: choose(func(o *Options) { o.Unprivileged = true }),
		},
	}
}

// timingSpecs are the options that set pace, time limits and retries.
func timingSpecs() []*spec {
	return []*spec{
		{
			long: []string{"timing"}, short: []string{"T"}, kind: value, arg: "0-5", topic: topicTiming,
			help: "Timing template: one number that sets rate, connections in flight, time limits and retries together, from 0 (slowest) to 5 (fastest). Any option below overrides its part of the template.",
			def:  "3",
			apply: func(o *Options, v string) error {
				n, err := parseTiming(v)
				if err != nil {
					return err
				}
				o.Timing.set(n)
				return nil
			},
		},
		{
			long: []string{"rate", "max-rate"}, kind: value, arg: "N", topic: topicTiming,
			help:  fmt.Sprintf("Most new connections a second, service probes included (ceiling %d). A scan starts at %d a second and doubles its pace while connections keep being answered.", scan.MaxRate, scan.DefaultRate),
			def:   "100",
			apply: number(func(o *Options) *setting[int] { return &o.Rate }, 1, scan.MaxRate),
		},
		{
			long: []string{"min-rate"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Never slow below N connections a second, even when connections stop being answered. If N is above -rate the rate is raised to N, which fixes the pace.",
			def:   "1",
			apply: number(func(o *Options) *setting[int] { return &o.MinRate }, 1, scan.MaxRate),
		},
		{
			long: []string{"scan-delay"}, kind: value, arg: "TIME", topic: topicTiming,
			help: "Leave at least TIME between the starts of two connections. It is another way to write -rate: 100ms is 10 a second. The longest delay is 1s.",
			apply: func(o *Options, v string) error {
				d, err := parseSpan(v)
				if err != nil {
					return err
				}
				if d <= 0 || d > time.Second {
					return errors.New("must be more than zero and at most 1s; RaadMap's slowest pace is one connection a second")
				}
				o.Rate.set(min(scan.MaxRate, max(1, int(time.Second/d))))
				return nil
			},
		},
		{
			long: []string{"max-scan-delay"}, kind: value, arg: "TIME", topic: topicTiming,
			help: "Never let the pace fall below one connection every TIME. A scan slows down when connections stop being answered, as far as one connection a second; this sets the slowest pace it may be brought to. It is another way to write -min-rate: 100ms is 10 a second. It never makes a scan faster than -rate. The longest delay is 1s.",
			def:  "1s",
			apply: func(o *Options, v string) error {
				d, err := parseSpan(v)
				if err != nil {
					return err
				}
				if d <= 0 || d > time.Second {
					return errors.New("must be more than zero and at most 1s; RaadMap's slowest pace is one connection a second")
				}
				o.MaxScanDelay.set(d)
				return nil
			},
		},
		{
			long: []string{"concurrency", "max-parallelism"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Most connection attempts in flight at once. By default it is sized so the rate can be kept up against ports that never answer: rate times -timeout, at least 50.",
			def:   "from rate and timeout",
			apply: number(func(o *Options) *setting[int] { return &o.Concurrency }, 1, maxConcurrencyFlag),
		},
		{
			long: []string{"min-concurrency", "min-parallelism"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Allow at least N connection attempts in flight, raising -concurrency if it is lower.",
			apply: number(func(o *Options) *setting[int] { return &o.MinConcurrency }, 1, maxConcurrencyFlag),
		},
		{
			long: []string{"identify-concurrency"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Most services identified at once.",
			def:   "50",
			apply: number(func(o *Options) *setting[int] { return &o.IdentifyConcurrency }, 1, maxConcurrencyFlag),
		},
		{
			long: []string{"timeout", "max-rtt-timeout"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Longest wait for a port to answer. The wait for a TCP port adapts to each host below this ceiling (-initial-rtt-timeout, -min-rtt-timeout), and a UDP port is waited for this long unless one of those two is given. No port is settled on a shorter wait: a TCP port silent for this long is filtered, and a UDP port is left between open and filtered.",
			def:   "2s",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.ConnectTimeout }, false),
		},
		{
			long: []string{"initial-rtt-timeout"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Wait TIME for a port of a host that has not answered yet. The wait for a TCP port adapts to each host: once a host has answered, every try of its ports but the last is waited for as long as its answers show is needed, the smoothed round-trip time plus four times its variance, the arithmetic of TCP's own timer (RFC 6298), never less than -min-rtt-timeout and never more than -timeout. The last try of a port always waits -timeout, so a slow answer is not taken for silence. A host that answers quickly is then scanned quickly, and a slow one keeps the time it needs. Giving this option or -min-rtt-timeout makes the wait for a UDP port adapt as well, and each request a UDP port is sent then gets one try that waits -timeout.",
			def:   "-timeout",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.InitialRTTTimeout }, false),
		},
		{
			long: []string{"min-rtt-timeout"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Never wait less than TIME for a port, however quickly its host answers (see -initial-rtt-timeout). Giving it makes the wait for a UDP port adapt as well. Give it the value of -timeout to wait the same for every port.",
			def:   scan.DefaultMinRTTTimeout.String() + ", or -timeout when that is shorter",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.MinRTTTimeout }, false),
		},
		{
			long: []string{"retries", "max-retries"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Try a silent port N more times before calling it filtered. A port that refuses is never retried: a refusal is an answer.",
			def:   "1",
			apply: number(func(o *Options) *setting[int] { return &o.MaxRetries }, 0, scan.MaxRetries),
		},
		{
			long: []string{"retry-sample"}, kind: value, arg: "N", topic: topicTiming,
			help:  "In each retry round, try N of a host's silent ports first, each waited for the whole -timeout; when none answers, settle the rest without retrying them (a TCP port as filtered), except that one never yet waited for the whole -timeout first gets one try that waits that long. 0 retries every silent port.",
			def:   "0",
			apply: number(func(o *Options) *setting[int] { return &o.RetrySample }, 0, maxRetrySample),
		},
		{
			long: []string{"host-timeout"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Give up on a host TIME after its first connection attempt. What was found is kept; ports not reached are left untested and the closing remarks say so. 0 is no limit.",
			def:   "0",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.HostTimeout }, true),
		},
		{
			long: []string{"probe-timeout"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Time allowed for each service probe's conversation.",
			def:   "3s",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.ProbeTimeout }, false),
		},
		{
			long: []string{"greeting-wait"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "How long to wait for a service that speaks first.",
			def:   "2s",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.GreetingWait }, false),
		},
		{
			long: []string{"port-budget"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Most time spent identifying one port. The greeting and the probes registered for the port number always run in full; 0 is no limit.",
			def:   "20s",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.PortBudget }, true),
		},
		{
			long: []string{"host-group", "max-hostgroup"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Scan N hosts side by side, taking each port across all of them before the next port, so consecutive connections go to different hosts.",
			def:   "256",
			apply: number(func(o *Options) *setting[int] { return &o.HostGroup }, 1, maxHostGroup),
		},
		{
			long: []string{"min-hostgroup"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Scan at least N hosts side by side, raising -host-group if it is lower.",
			apply: number(func(o *Options) *setting[int] { return &o.MinHostGroup }, 1, maxHostGroup),
		},
	}
}
