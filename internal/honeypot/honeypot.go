// Package honeypot weighs what a scan learnt of one host for signs that
// the host is a honeypot: a decoy that imitates services to watch the
// people who probe it. It never decides that a host is one. It reports a
// host as a likely honeypot, with each reason and a confidence, when the
// signs together are strong enough, and reports nothing otherwise.
//
// Two kinds of sign are weighed. A signature is a default answer of a
// known honeypot program (a greeting, the digest of the SSH algorithms it
// offers, a computer name), kept in the fingerprint database as an entry
// with a honeypot named (fingerprint.Entry.Honeypot). An inconsistency is
// something no real host does: every port open, the same greeting from
// unrelated services, operating systems of two families, an industrial
// controller beside general-purpose servers, an SSH server whose
// algorithms its stated release could not offer, or one that stops after
// its greeting.
//
// Each sign has a weight between 0 and 1, read as the chance that it alone
// shows a honeypot. The signs are combined as independent chances (the
// chance that none of them shows one is the product of one minus each
// weight), and a host is reported only when the combined score is at
// least LikelyScore and at least two signs agree, or when one sign weighs
// at least StrongSign by itself. A real host, even an oddly configured
// one, shows at most one weak sign, which is never enough.
package honeypot

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
)

// Thresholds of the assessment.
const (
	// LikelyScore is the combined score at or above which two or more
	// signs make a host a likely honeypot.
	LikelyScore = 0.5
	// StrongSign is the weight at or above which one sign alone makes a
	// host a likely honeypot: a service naming a honeypot program in its
	// own greeting, say.
	StrongSign = 0.8
	// SharedSign is the weight below which a signature is text that real
	// software sends as well (a stock FTP, POP3 or IMAP greeting, the SSH
	// greeting of a current release). Such signs add to a verdict that
	// another sign supports, but never make one among themselves: a real
	// mail and file host sends three of them.
	SharedSign = 0.5
	// SharedInconsistency is the weight an inconsistency needs to open a
	// verdict; uniform timing, at less, never does.
	SharedInconsistency = 0.3
	// mediumScore and highScore bound the confidence bands: below
	// mediumScore the confidence is low, below highScore medium, and high
	// at highScore or above.
	mediumScore = 0.65
	highScore   = 0.85
)

// Weights of the inconsistencies. Each is RaadMap's own judgement of how
// rarely a real host shows the sign, set after scanning real services and
// honeypots side by side in the lab docs/HONEYPOTS.md describes.
const (
	weightSSHContradiction = 0.45
	weightSSHNoKeyExchange = 0.3
	weightEveryPortOpen    = 0.35
	weightSameGreeting     = 0.3
	weightOSMix            = 0.3
	weightICSBesideIT      = 0.3
	weightUniformTiming    = 0.1
	weightOneProtocol      = 0.3
)

// Limits the inconsistencies are measured against.
const (
	// everyPortScanned is the fewest ports a host must have had tried for
	// "every port open" to mean anything, and everyPortShare the share of
	// them that must be open.
	everyPortScanned = 50
	everyPortShare   = 0.9
	// sameGreetingPorts is the fewest ports that must send one greeting,
	// and wellKnownPort bounds the port numbers whose registered services
	// are compared.
	sameGreetingPorts = 3
	wellKnownPort     = 1024
	// timingSamples is the fewest timed answers the timing sign needs,
	// timingFloor the median below which every network answers too
	// evenly for the sign to mean anything, and timingSpread the spread,
	// as a share of the median, below which the answers are uniform.
	timingSamples = 10
	timingFloor   = 5 * time.Millisecond
	timingSpread  = 0.02
	// greetingBytes bounds the part of a greeting compared.
	greetingBytes = 256
	// unrelatedPorts is the fewest well-known ports, registered for as
	// many different services, that must answer as one other protocol, and
	// listedPorts the most of them a reason names.
	unrelatedPorts = 5
	listedPorts    = 8
)

// Port is what the assessment reads of one open port.
type Port struct {
	// Number is the port number and UDP reports a UDP port.
	Number int
	UDP    bool
	// Service, Product, Version and OS are what identification named.
	Service string
	Product string
	Version string
	OS      string
	// Registered is the service the port number is registered for, or "".
	Registered string
	// Greeting is what the service said first, unasked, or nil.
	Greeting []byte
	// Signatures are the honeypot signatures its answers matched.
	Signatures []fingerprint.Signature
	// SSHContradictions counts the algorithms an SSH server offered that
	// the release it named could not offer, and SSHNoKeyExchange reports
	// one that stopped after its identification string.
	SSHContradictions int
	SSHNoKeyExchange  bool
}

// Host is what the assessment reads of one host.
type Host struct {
	// Ports are its open ports.
	Ports []Port
	// Scanned is how many TCP ports were tried and Open how many of them
	// were open.
	Scanned int
	Open    int
	// Latencies are the times its answers to the scan took.
	Latencies []time.Duration
}

// sign is one thing that points to a honeypot.
type sign struct {
	weight float64
	reason string
	// program is the honeypot program the sign names, or "".
	program string
	// signature marks a sign read from a program's defaults (a signature
	// or its default ports), rather than an inconsistency no real host
	// shows. Below SharedSign such a sign is text or a port real software
	// uses too, and Assess never makes a verdict of those alone.
	signature bool
	// weak marks an inconsistency real hosts can show: operating systems
	// of two families on one address (a NAT gateway forwarding to several
	// machines) and even timing (a steady path). It adds to a verdict but
	// never opens one.
	weak bool
}

// Assess weighs the signs a host shows and returns the assessment to
// report, or nil when the host is not a likely honeypot.
func Assess(h Host) *output.Honeypot {
	signs := signaturesOf(h)
	signs = append(signs, inconsistencies(h)...)
	if len(signs) == 0 {
		return nil
	}
	miss := 1.0
	strongest := 0.0
	for _, s := range signs {
		miss *= 1 - s.weight
		strongest = math.Max(strongest, s.weight)
	}
	score := 1 - miss
	if strongest < StrongSign && (score < LikelyScore || len(signs) < 2) {
		return nil
	}
	if !slices.ContainsFunc(signs, opensVerdict) {
		// Every sign is one real hosts show too: no verdict.
		return nil
	}
	sort.SliceStable(signs, func(i, j int) bool { return signs[i].weight > signs[j].weight })
	out := &output.Honeypot{Score: math.Round(score*100) / 100, Confidence: confidence(score)}
	for _, s := range signs {
		out.Reasons = append(out.Reasons, s.reason)
		if s.program != "" && !slices.Contains(out.Programs, s.program) {
			out.Programs = append(out.Programs, s.program)
		}
	}
	return out
}

// opensVerdict reports whether a sign is one real hosts do not show, so a
// verdict may rest on it: a signature or default port of SharedSign or
// more, or an inconsistency of SharedInconsistency or more that is not
// weak. The signs real hosts show too (stock text, a release's own SSH
// greeting, a NAT gateway's mix of operating systems, a steady network
// path's even timing) only add to a verdict another sign opens.
func opensVerdict(s sign) bool {
	if s.signature {
		return s.weight >= SharedSign
	}
	return !s.weak && s.weight >= SharedInconsistency
}

// confidence names the band a score falls in.
func confidence(score float64) string {
	switch {
	case score < mediumScore:
		return output.ConfidenceLow
	case score < highScore:
		return output.ConfidenceMedium
	}
	return output.ConfidenceHigh
}

// signaturesOf turns the honeypot signatures the host's answers matched
// into signs. One answer counts once, by its strongest signature, however
// many signatures of the collections it matched, and one signature counts
// once however many ports matched it. The default ports of a honeypot
// program are a sign when two or more of one program's are open, counted
// once per program, unless every port is open, which opens every
// program's ports alike.
func signaturesOf(h Host) []sign {
	var out []sign
	seen := make(map[string]bool)
	for _, p := range h.Ports {
		best := make(map[string]fingerprint.Signature)
		var order []string
		for _, s := range p.Signatures {
			key := s.Probe + "\x00" + s.Part
			cur, ok := best[key]
			if !ok {
				order = append(order, key)
			}
			if !ok || s.Weight > cur.Weight {
				best[key] = s
			}
		}
		for _, key := range order {
			s := best[key]
			if seen[s.ID] {
				continue
			}
			seen[s.ID] = true
			out = append(out, sign{
				weight:    s.Weight,
				reason:    fmt.Sprintf("port %s sends %s %s sends by default", portName(p), defaultKind(s), s.Honeypot),
				program:   s.Honeypot,
				signature: true,
			})
		}
	}
	if everyPortOpen(h) {
		return out
	}
	open := make(map[int]bool)
	for _, p := range h.Ports {
		if !p.UDP {
			open[p.Number] = true
		}
	}
	// One program's default ports count once, by the strongest set they
	// open, however many sets name them.
	byProgram := make(map[string]sign)
	var programs []string
	for _, set := range slices.Concat(convertedPorts, observedPorts) {
		var hit []string
		for _, n := range set.Ports {
			if open[n] {
				hit = append(hit, fmt.Sprint(n))
			}
		}
		if len(hit) < 2 {
			continue
		}
		cur, ok := byProgram[set.Honeypot]
		if !ok {
			programs = append(programs, set.Honeypot)
		}
		if !ok || set.Weight > cur.weight {
			byProgram[set.Honeypot] = sign{
				weight:    set.Weight,
				reason:    fmt.Sprintf("ports %s are open, which %s listens on by default", strings.Join(hit, ", "), set.Honeypot),
				program:   set.Honeypot,
				signature: true,
			}
		}
	}
	for _, p := range programs {
		out = append(out, byProgram[p])
	}
	return out
}

// defaultKind names the kind of default a signature matched, from the
// answer and the part of it it was matched on.
func defaultKind(s fingerprint.Signature) string {
	switch {
	case s.Part == fingerprint.PartHASSHServer:
		return "the SSH algorithm digest"
	case s.Part == fingerprint.PartMySQLVersion:
		return "the database version"
	case s.Part == fingerprint.PartDecoded:
		return "a protocol field value"
	case s.Part == fingerprint.PartSNMPSysDescr:
		return "the system description"
	case s.Part == fingerprint.PartTitle:
		return "the page title"
	case strings.HasPrefix(s.Part, fingerprint.PartHeaderPrefix):
		return "the " + strings.TrimPrefix(s.Part, fingerprint.PartHeaderPrefix) + " header"
	case strings.HasPrefix(s.Probe, "http-"):
		return "the web answer"
	case s.Probe == "greeting":
		return "the greeting"
	}
	return "the answer"
}

// everyPortOpen reports whether nearly every TCP port tried on the host is
// open.
func everyPortOpen(h Host) bool {
	return h.Scanned >= everyPortScanned && float64(h.Open) >= everyPortShare*float64(h.Scanned)
}

// inconsistencies returns the signs that are not signatures: things a real
// host does not do.
func inconsistencies(h Host) []sign {
	var out []sign
	for _, p := range h.Ports {
		if p.SSHContradictions > 0 {
			out = append(out, sign{weight: weightSSHContradiction, reason: fmt.Sprintf(
				"the SSH server on port %s offers %d algorithm(s) the release it names could not offer", portName(p), p.SSHContradictions)})
		}
		if p.SSHNoKeyExchange {
			out = append(out, sign{weight: weightSSHNoKeyExchange, reason: fmt.Sprintf(
				"the SSH server on port %s stops after its greeting and never starts a key exchange", portName(p))})
		}
	}
	if everyPortOpen(h) {
		out = append(out, sign{weight: weightEveryPortOpen, reason: fmt.Sprintf(
			"%d of the %d TCP ports tried are open", h.Open, h.Scanned)})
	}
	if s, ok := sameGreeting(h.Ports); ok {
		out = append(out, s)
	}
	if s, ok := oneProtocolEverywhere(h.Ports); ok {
		out = append(out, s)
	}
	if s, ok := osMix(h.Ports); ok {
		out = append(out, s)
	}
	if s, ok := icsBesideIT(h.Ports); ok {
		out = append(out, s)
	}
	if s, ok := uniformTiming(h.Latencies); ok {
		out = append(out, s)
	}
	return out
}

// sameGreeting finds one greeting sent by several ports, two or more of
// them well-known ports registered for different services: a real host
// runs a different program for each, and they introduce themselves
// differently. One program listening on several ports (an SSH server on
// 22 and 2222) is not counted.
func sameGreeting(ports []Port) (sign, bool) {
	groups := make(map[string][]Port)
	for _, p := range ports {
		if len(p.Greeting) == 0 {
			continue
		}
		g := p.Greeting[:min(len(p.Greeting), greetingBytes)]
		groups[string(g)] = append(groups[string(g)], p)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		group := groups[k]
		if len(group) < sameGreetingPorts {
			continue
		}
		services := make(map[string]bool)
		var names []string
		for _, p := range group {
			names = append(names, portName(p))
			if p.Number < wellKnownPort && p.Registered != "" {
				services[p.Registered] = true
			}
		}
		if len(services) >= 2 {
			return sign{weight: weightSameGreeting, reason: fmt.Sprintf(
				"ports %s, registered for different services, send the same greeting", strings.Join(names, ", "))}, true
		}
	}
	return sign{}, false
}

// oneProtocolEverywhere finds one protocol answering on many well-known
// ports registered for other services: a web server on the ports of SSH,
// name service, Kerberos and mail, say. A real host runs the service each
// port is registered for, or moves one service to a port or two of its
// own; a decoy that answers every port with one handler does neither.
func oneProtocolEverywhere(ports []Port) (sign, bool) {
	byService := make(map[string][]Port)
	for _, p := range ports {
		s := strings.ToLower(p.Service)
		if s == "" || s == output.ServiceUnknown || p.UDP || p.Number >= wellKnownPort || p.Registered == "" {
			continue
		}
		if strings.EqualFold(p.Registered, s) || strings.Contains(strings.ToLower(p.Registered), s) {
			continue
		}
		byService[s] = append(byService[s], p)
	}
	services := make([]string, 0, len(byService))
	for s := range byService {
		services = append(services, s)
	}
	sort.Strings(services)
	for _, s := range services {
		group := byService[s]
		registered := make(map[string]bool)
		var names []string
		for _, p := range group {
			registered[p.Registered] = true
			names = append(names, portName(p))
		}
		if len(group) >= unrelatedPorts && len(registered) >= unrelatedPorts {
			if len(names) > listedPorts {
				names = append(names[:listedPorts], "and more")
			}
			return sign{weight: weightOneProtocol, reason: fmt.Sprintf(
				"%d well-known ports registered for other services answer as %s: %s", len(group), s, strings.Join(names, ", "))}, true
		}
	}
	return sign{}, false
}

// windowsOnly are products that run on Windows alone, with the release
// from which a product also runs elsewhere (0 for none), so that a host
// stating a Unix family beside one of them shows two families.
var windowsOnly = map[string]int{
	"Microsoft SQL Server": 14,
	"Microsoft IIS":        0,
}

// familyOfProduct returns "Windows" for a product of windowsOnly in a
// release that runs on Windows alone, and "" otherwise.
func familyOfProduct(p Port) string {
	since, ok := windowsOnly[p.Product]
	if !ok {
		return ""
	}
	if since == 0 {
		return "Windows"
	}
	major, _, _ := strings.Cut(p.Version, ".")
	n, err := strconv.Atoi(major)
	if err != nil || n >= since {
		return ""
	}
	return "Windows"
}

// osFamilies maps words of an operating system name to its family.
var osFamilies = []struct{ word, family string }{
	{"windows", "Windows"},
	{"linux", "Unix"}, {"ubuntu", "Unix"}, {"debian", "Unix"}, {"centos", "Unix"}, {"red hat", "Unix"},
	{"fedora", "Unix"}, {"alpine", "Unix"}, {"freebsd", "Unix"}, {"openbsd", "Unix"}, {"netbsd", "Unix"},
	{"unix", "Unix"}, {"macos", "Unix"}, {"solaris", "Unix"},
	{"ios", "network device"}, {"junos", "network device"}, {"routeros", "network device"},
}

// familyOf returns the family of an operating system name, or "".
func familyOf(os string) string {
	low := strings.ToLower(os)
	for _, f := range osFamilies {
		if strings.Contains(low, f.word) {
			return f.family
		}
	}
	return ""
}

// osMix reports services of one host stating operating systems of
// different families, as a real host cannot run Windows and Linux at once.
func osMix(ports []Port) (sign, bool) {
	stated := make(map[string]string)
	for _, p := range ports {
		if f := familyOf(p.OS); f != "" {
			if _, ok := stated[f]; !ok {
				stated[f] = fmt.Sprintf("%s on port %s", p.OS, portName(p))
			}
		}
		if f := familyOfProduct(p); f != "" {
			if _, ok := stated[f]; !ok {
				stated[f] = fmt.Sprintf("%s %s on port %s, which runs on %s alone", p.Product, p.Version, portName(p), f)
			}
		}
	}
	if len(stated) < 2 {
		return sign{}, false
	}
	families := make([]string, 0, len(stated))
	for f := range stated {
		families = append(families, f)
	}
	sort.Strings(families)
	var parts []string
	for _, f := range families {
		parts = append(parts, stated[f])
	}
	return sign{weight: weightOSMix, weak: true, reason: "its services state operating systems of different families: " + strings.Join(parts, "; ")}, true
}

// icsServices are services of industrial control, and itServices those of
// general-purpose servers no controller runs beside them. A controller's
// own web page, file transfer, telnet and SNMP are left out, since real
// controllers serve them.
var (
	icsServices = map[string]bool{
		"modbus": true, "s7": true, "iso-tsap": true, "dnp3": true, "enip": true, "ethernet-ip": true,
		"bacnet": true, "iec-104": true, "fins": true,
	}
	itServices = map[string]bool{
		"ssh": true, "smb": true, "microsoft-ds": true, "msrpc": true, "rdp": true, "ms-wbt-server": true,
		"mysql": true, "postgresql": true, "ms-sql": true, "mssql": true, "ipmi": true, "ldap": true,
		"kerberos": true, "smtp": true, "imap": true, "pop3": true, "redis": true,
	}
)

// icsBesideIT reports an identified industrial-control service on the same
// host as a general-purpose server.
func icsBesideIT(ports []Port) (sign, bool) {
	var ics, it string
	for _, p := range ports {
		s := strings.ToLower(p.Service)
		if ics == "" && icsServices[s] {
			ics = fmt.Sprintf("%s on port %s", p.Service, portName(p))
		}
		if it == "" && itServices[s] {
			it = fmt.Sprintf("%s on port %s", p.Service, portName(p))
		}
	}
	if ics == "" || it == "" {
		return sign{}, false
	}
	return sign{weight: weightICSBesideIT, reason: "an industrial controller's service (" + ics + ") answers beside a general-purpose server's (" + it + ")"}, true
}

// uniformTiming reports answers that took the same time to well within a
// small share of it, over a network slow enough for real hosts to vary.
func uniformTiming(latencies []time.Duration) (sign, bool) {
	if len(latencies) < timingSamples {
		return sign{}, false
	}
	sorted := slices.Clone(latencies)
	slices.Sort(sorted)
	median := sorted[len(sorted)/2]
	if median < timingFloor {
		return sign{}, false
	}
	low, high := sorted[len(sorted)/10], sorted[len(sorted)*9/10]
	if float64(high-low) > timingSpread*float64(median) {
		return sign{}, false
	}
	return sign{weight: weightUniformTiming, weak: true, reason: fmt.Sprintf(
		"its answers all took %s to within %s", median.Round(time.Millisecond/10), (high - low).Round(time.Microsecond))}, true
}

// portName writes a port as "22" or "161/udp".
func portName(p Port) string {
	if p.UDP {
		return fmt.Sprintf("%d/udp", p.Number)
	}
	return fmt.Sprint(p.Number)
}

// portSet is one set of ports a honeypot program listens on by default,
// recorded by a collection (converted_ports.go) or seen by RaadMap
// (observed_ports.go).
type portSet struct {
	Name     string
	Ports    []int
	Honeypot string
	Note     string
	Weight   float64
}
