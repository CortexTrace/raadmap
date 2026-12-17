package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The honeypot signature collections the converter reads, at their pinned
// commits.
var (
	honeypotJSONPin = pin{entry: "MIRAGE", commit: "4bb1783beaf2be1cb3417f536405f0529de1441e"}
	honeypotPyPin   = pin{entry: "potsnitch", commit: "45cdd2c97959a26ae83f306175f69461242a3127"}
)

// Files of the two collections, from the top of their checkouts.
const (
	honeypotJSONFile = "mirage/probe/signatures.json"
	honeypotPyFile   = "potsnitch/signatures/versions.py"
	honeypotFamily   = "converted-honeypots"
	honeypotPortsOut = "internal/honeypot/converted_ports.go"
)

// jsonSignatures is the layout of the JSON collection.
type jsonSignatures struct {
	SSHBanners []struct {
		Banner   string  `json:"banner"`
		Honeypot string  `json:"honeypot"`
		Note     string  `json:"note"`
		Weight   float64 `json:"weight"`
	} `json:"ssh_banners"`
	HASSHServer []struct {
		Hash     string  `json:"hash"`
		Honeypot string  `json:"honeypot"`
		Note     string  `json:"note"`
		Weight   float64 `json:"weight"`
	} `json:"hassh_server"`
	ServiceBanners []struct {
		Family   string  `json:"port_family"`
		Pattern  string  `json:"pattern"`
		Honeypot string  `json:"honeypot"`
		Note     string  `json:"note"`
		Weight   float64 `json:"weight"`
	} `json:"service_banners"`
	SuspiciousPorts map[string]struct {
		Ports    []int   `json:"ports"`
		Honeypot string  `json:"honeypot"`
		Note     string  `json:"note"`
		Weight   float64 `json:"weight"`
	} `json:"suspicious_ports"`
}

// honeypotPort is one set of ports a honeypot program listens on by
// default, as the converter writes it into Go source.
type honeypotPort struct {
	name     string
	ports    []int
	honeypot string
	note     string
	weight   float64
}

// addHoneypots converts both honeypot signature collections: the
// signatures that match an answer become entries of the
// converted-honeypots family, and the default ports become Go source for
// the honeypot assessment.
func (s *entrySet) addHoneypots(jsonDir, pyDir string, rep *Report) error {
	if jsonDir != "" {
		if err := checkPin(jsonDir, honeypotJSONPin); err != nil {
			return err
		}
		if err := s.addHoneypotJSON(filepath.Join(jsonDir, honeypotJSONFile), rep); err != nil {
			return err
		}
	}
	if pyDir != "" {
		if err := checkPin(pyDir, honeypotPyPin); err != nil {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(pyDir, honeypotPyFile))
		if err != nil {
			return err
		}
		values, notes := pyAssignments(string(raw))
		s.addHoneypotPython(values, notes, rep)
	}
	return nil
}

// addSignature files one honeypot signature. When a signature with the
// same probe, part and pattern is filed already (the two collections state
// some of the same defaults, and one default must count once), it keeps
// the lower of the two weights, the more cautious judgement.
func (s *entrySet) addSignature(p pin, file, honeypot string, weight float64, probe, part, match, detail string, examples ...string) {
	key := probe + "\x00" + part + "\x00" + match
	if s.signatures == nil {
		s.signatures = make(map[string]int)
	}
	if i, ok := s.signatures[key]; ok {
		e := &s.files[honeypotFamily].Fingerprints[i]
		e.Weight = min(e.Weight, weight)
		return
	}
	if f := s.files[honeypotFamily]; f != nil {
		s.signatures[key] = len(f.Fingerprints)
	} else {
		s.signatures[key] = 0
	}
	var ex []example
	for _, e := range examples {
		ex = append(ex, example{Text: e})
	}
	s.add(honeypotFamily, outEntry{
		ID: s.ids.next(honeypotFamily, honeypot+" "+probe), Service: "honeypot", Probe: probe, Part: part,
		Match: match, Product: honeypot, Honeypot: honeypot, Weight: weight,
		Source:   outSource{Kind: kindThirdParty, Entry: p.entry, Detail: file + ", " + detail},
		examples: ex,
	})
}

// exactLine is a pattern for an answer that starts with text and ends the
// line there.
func exactLine(text string) string {
	return `^` + bytePattern(text) + `\r?\n`
}

// unnamedHoneypot is the honeypot a signature names when the collection
// says only that the answer names a honeypot, not which.
const unnamedHoneypot = "a honeypot program"

// genericHoneypot is how the JSON collection names no program: a row whose
// pattern finds a honeypot named in an answer, whichever it is.
const genericHoneypot = "generic"

// fromProgramFiles is why a signature or a port set is left out when its
// value was taken from a honeypot program's own files.
const fromProgramFiles = "taken from a honeypot program's own files; recorded by observation instead"

// recordedRunning finds a note saying that the collection recorded a value
// from a running program: "measured 2026-12", "captured from
// cowrie/cowrie:latest".
var recordedRunning = regexp.MustCompile(`(?i)\b(measured|captured|observed)\b`)

// notRecordedRunning finds a note that uses one of those words to say the
// opposite: a negated one ("not measured", "never observed") or one that
// places the value in the program's files ("observed in the shipped
// configuration"). Such a note does not keep its row: the rule fails closed.
var notRecordedRunning = regexp.MustCompile(`(?i)\b(not|never|un)[\s-]*(measured|captured|observed)\b|\b(measured|captured|observed)\s+(in|from)\s+(the\s+|its\s+)?(shipped|default|stock|source|config|configuration|template|templates|code)\b`)

// takenFromProgramFiles reports whether a row of a collection holds a value
// the collection took from a honeypot program's own source, configuration or
// templates, which RaadMap does not carry: many of the programs are under
// licences that are not permissive, and RaadMap records a program's answers
// by running it instead (db/honeypots.yaml).
//
// Both collections are collections of the defaults of honeypot programs:
// the JSON one says so of itself ("Known defaults of open-source
// honeypots"), and the Python one lists each program's signatures by its
// releases. A program's default is set in its own files, and the notes say
// where ("built-in default `[ssh] version`", "welcome_msg in Dionaea's
// shipped ftp.yaml", "Conpot's default HTTP template"). Each collection
// marks the values it recorded from a running program instead, and only
// those rows are kept, with the rows that name no program at all.
func takenFromProgramFiles(honeypot, note string) bool {
	if honeypot == "" || honeypot == genericHoneypot {
		return false
	}
	return !recordedRunning.MatchString(note) || notRecordedRunning.MatchString(note)
}

// unnamedWeight caps the weight of such a signature below
// honeypot.StrongSign. It matches a word ("cowrie", "honeypot"), and a word
// is no proof: a shop selling cowrie shells, a garden centre's Venus
// flytrap page or a mail host named for a honeypot project carry one. So it
// counts only beside another sign, never alone.
const unnamedWeight = 0.45

// sharedFTPWeight caps an FTP greeting signature below
// honeypot.SharedSign: the greeting is text a real server may send, so it
// adds to a verdict another sign supports and never opens one.
const sharedFTPWeight = 0.45

// defaultsSuffix ends the name of a port set that lists the ports a
// honeypot program listens on unless its owner changes them; only those
// sets are converted.
const defaultsSuffix = "_defaults"

// unnamedPlaces are where such a signature is looked for: a service's own
// greeting alone. A web page's title, a Server header and an SNMP system
// description are written by whoever runs the site, so a word there says
// nothing about the program answering.
var unnamedPlaces = []place{{"greeting", ""}}

// place is one probe and part a signature is matched on.
type place struct{ probe, part string }

// bannerPlaces are where a service banner signature of each family of the
// JSON collection is looked for. "any" is read where a service names
// itself (a greeting, a web server's Server header and page title, an SNMP
// agent's system description) and never in a whole web page, where a word
// such as "honeypot" is often the name of a form field that traps spam.
var bannerPlaces = map[string][]place{
	"ftp":  {{"greeting", ""}},
	"http": {{"http-get", ""}, {"http-get-redirect", ""}},
	"any": {
		{"greeting", ""}, {"http-get", "header:Server"}, {"http-get", "title"},
		{"http-get-redirect", "header:Server"}, {"http-get-redirect", "title"},
		{"udp-snmp-v2c-get", "snmp-sysdescr"}, {"udp-snmp-v1-get", "snmp-sysdescr"},
	},
}

// addHoneypotJSON converts the JSON collection.
func (s *entrySet) addHoneypotJSON(path string, rep *Report) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var sig jsonSignatures
	if err := json.Unmarshal(raw, &sig); err != nil {
		return err
	}
	file := honeypotJSONFile
	for _, b := range sig.SSHBanners {
		rep.read(file)
		if takenFromProgramFiles(b.Honeypot, b.Note) {
			rep.drop(file, fromProgramFiles)
			continue
		}
		s.addSignature(honeypotJSONPin, file, b.Honeypot, b.Weight, "greeting", "", exactLine(b.Banner),
			fmt.Sprintf("ssh_banners %q: %s", b.Banner, b.Note), b.Banner+"\r\n")
		rep.keep(file)
	}
	for _, h := range sig.HASSHServer {
		rep.read(file)
		if takenFromProgramFiles(h.Honeypot, h.Note) {
			rep.drop(file, fromProgramFiles)
			continue
		}
		s.addSignature(honeypotJSONPin, file, h.Honeypot, h.Weight, "ssh-kexinit", "hassh-server", `^`+regexp.QuoteMeta(h.Hash)+`$`,
			fmt.Sprintf("hassh_server %s: %s", h.Hash, h.Note))
		rep.keep(file)
	}
	for _, b := range sig.ServiceBanners {
		rep.read(file)
		if takenFromProgramFiles(b.Honeypot, b.Note) {
			rep.drop(file, fromProgramFiles)
			continue
		}
		match, err := convertPattern(b.Pattern, []string{flagLines})
		if err != nil {
			rep.drop(file, "the pattern has no Go form: "+err.Error())
			continue
		}
		places := bannerPlaces[b.Family]
		if places == nil {
			rep.drop(file, "a service family RaadMap has no probe for")
			continue
		}
		honeypot, weight := b.Honeypot, b.Weight
		if honeypot == genericHoneypot {
			honeypot, weight, places = unnamedHoneypot, min(weight, unnamedWeight), unnamedPlaces
		}
		if b.Family == "ftp" {
			// An FTP greeting is the whole first line, so the pattern ends
			// where the line does (a closing full stop allowed): a prefix
			// would match a longer greeting a real server sends. And it is
			// text a real server's owner may set (a Synology NAS sends the
			// one Dionaea copies), so it weighs as a shared sign.
			match, weight = match+`\.?\r?$`, min(weight, sharedFTPWeight)
		}
		for _, at := range places {
			s.addSignature(honeypotJSONPin, file, honeypot, weight, at.probe, at.part, match,
				fmt.Sprintf("service_banners %q: %s", b.Pattern, b.Note))
		}
		rep.keep(file)
	}
	names := make([]string, 0, len(sig.SuspiciousPorts))
	for name := range sig.SuspiciousPorts {
		names = append(names, name)
	}
	sort.Strings(names)
	// The default ports are written afresh even when every set is left
	// out, so that no set of an earlier conversion stays behind.
	s.honeypotPorts = make([]honeypotPort, 0, len(names))
	for _, name := range names {
		p := sig.SuspiciousPorts[name]
		rep.read(file)
		if !strings.HasSuffix(name, defaultsSuffix) {
			// A set such as "ics" lists a protocol's registered ports
			// (S7 102, Modbus 502, DNP3 20000, EtherNet/IP 44818), which
			// every real controller and gateway listens on: no sign of a
			// honeypot. The assessment weighs an industrial service beside
			// general-purpose ones by its own rule instead.
			rep.drop(file, "a protocol's registered ports, not a honeypot program's defaults")
			continue
		}
		if takenFromProgramFiles(p.Honeypot, p.Note) {
			// A program's default ports are set in its configuration as
			// much as its greetings are.
			rep.drop(file, fromProgramFiles)
			continue
		}
		s.honeypotPorts = append(s.honeypotPorts, honeypotPort{name: name, ports: p.Ports, honeypot: p.Honeypot, note: p.Note, weight: p.Weight})
		rep.keep(file)
	}
	return nil
}

// pyRule says how one table of the Python collection becomes signatures:
// where its values are, which honeypot they belong to, the probe and part
// they are matched on, how a value becomes a pattern and an example, and
// the weight one match lends. The weights are RaadMap's: the collection
// gives none, so each is set by how often a real service sends the same
// value (a greeting a real distribution also sends weighs little, a name
// only the honeypot uses weighs more).
type pyRule struct {
	path     []string
	honeypot string
	probe    string
	part     string
	pattern  func(string) string
	example  func(string) string
	weight   float64
	why      string
	// weights holds a different weight for particular values of the
	// table, where one value is much more telling than the others.
	weights map[string]float64
}

// Patterns of the rules.
var (
	prefixOf  = func(v string) string { return `^` + bytePattern(strings.TrimRight(v, "\r\n")) }
	lineOf    = func(v string) string { return exactLine(strings.TrimRight(v, "\r\n")) }
	keyLineOf = func(key string) func(string) string {
		return func(v string) string { return `(?m)^` + key + `=` + regexp.QuoteMeta(v) + `$` }
	}
	asLine  = func(v string) string { return strings.TrimRight(v, "\r\n") + "\r\n" }
	asIs    = func(v string) string { return v }
	jsonKey = func(key string) func(string) string {
		return func(v string) string { return `"` + key + `"\s*:\s*"` + regexp.QuoteMeta(v) + `"` }
	}
)

// pyRules are the tables of the Python collection RaadMap converts.
var pyRules = []pyRule{
	{path: []string{"COWRIE_SIGNATURES", "banners", "v2.5+"}, honeypot: "Cowrie", probe: "greeting", pattern: lineOf, example: asLine, weight: 0.2, why: "the SSH greeting Cowrie 2.5 and later ship, a current Debian release's too"},
	{path: []string{"COWRIE_SIGNATURES", "banners", "v1.x-2.4"}, honeypot: "Cowrie", probe: "greeting", pattern: lineOf, example: asLine, weight: 0.45, why: "Cowrie's long-standing default SSH greeting, from a Debian release long out of support"},
	{path: []string{"COWRIE_SIGNATURES", "banners", "tpot_24"}, honeypot: "T-Pot", probe: "greeting", pattern: lineOf, example: asLine, weight: 0.15, why: "the SSH greeting of Cowrie as T-Pot 24 ships it, a current Ubuntu release's too"},
	{path: []string{"COWRIE_SIGNATURES", "banners", "kippo"}, honeypot: "Kippo", probe: "greeting", pattern: lineOf, example: asLine, weight: 0.45, why: "Kippo's default SSH greeting, from a Debian release long out of support"},
	{path: []string{"COWRIE_SIGNATURES", "banners", "alternatives"}, honeypot: "Cowrie", probe: "greeting", pattern: lineOf, example: asLine, weight: 0.1, why: "a greeting Cowrie is often set to, which real releases also send"},
	{path: []string{"HERALDING_SSH_SIGNATURES", "banners"}, honeypot: "Heralding", probe: "greeting", pattern: lineOf, example: asLine, weight: 0.2, why: "Heralding's SSH greeting, a real Ubuntu release's too"},
	{path: []string{"DIONAEA_SIGNATURES", "ftp_banners", "current"}, honeypot: "Dionaea", probe: "greeting", pattern: lineOf, example: asIs, weight: 0.45, why: "an FTP greeting of Dionaea"},
	{path: []string{"DIONAEA_SIGNATURES", "ftp_banners", "legacy"}, honeypot: "Dionaea", probe: "greeting", pattern: lineOf, example: asIs, weight: sharedFTPWeight, why: "an older FTP greeting of Dionaea"},
	{path: []string{"DIONAEA_SIGNATURES", "smb", "servers"}, honeypot: "Dionaea", probe: "smb-ntlm", part: "decoded", pattern: keyLineOf("ntlm_netbios_computer"), weight: 0.3, weights: dionaeaServerWeights, why: "a computer name Dionaea's SMB service gives"},
	{path: []string{"DIONAEA_SIGNATURES", "smb", "servers"}, honeypot: "Dionaea", probe: "smb1-negotiate", part: "decoded", pattern: keyLineOf("smb1_server"), weight: 0.3, weights: dionaeaServerWeights, why: "a computer name Dionaea's SMB service gives"},
	{path: []string{"MAILONEY_SIGNATURES", "banners"}, honeypot: "Mailoney", probe: "greeting", pattern: prefixOf, example: asIs, weight: 0.5, why: "Mailoney's SMTP greeting"},
	{path: []string{"HERALDING_MAIL_SIGNATURES", "smtp"}, honeypot: "Heralding", probe: "greeting", pattern: func(v string) string { return regexp.QuoteMeta(v) }, example: func(v string) string { return "220 " + v + "\r\n" }, weight: 0.15, why: "Heralding's SMTP greeting, an old mail server's too"},
	{path: []string{"HERALDING_MAIL_SIGNATURES", "pop3"}, honeypot: "Heralding", probe: "greeting", pattern: prefixOf, example: asIs, weight: 0.15, why: "Heralding's POP3 greeting"},
	{path: []string{"HERALDING_MAIL_SIGNATURES", "imap"}, honeypot: "Heralding", probe: "greeting", pattern: prefixOf, example: asIs, weight: 0.15, why: "Heralding's IMAP greeting"},
	{path: []string{"TELNET_HONEYPOT_SIGNATURES", "cowrie", "banners"}, honeypot: "Cowrie", probe: "greeting", pattern: prefixOf, example: asIs, weight: 0.35, why: "Cowrie's telnet opening"},
	{path: []string{"TELNET_HONEYPOT_SIGNATURES", "telnetlogger", "banners"}, honeypot: "telnetlogger", probe: "greeting", pattern: prefixOf, example: asIs, weight: 0.35, why: "telnetlogger's telnet opening"},
	{path: []string{"TELNET_HONEYPOT_SIGNATURES", "honeypy", "banners"}, honeypot: "HoneyPy", probe: "greeting", pattern: prefixOf, example: asIs, weight: 0.4, why: "HoneyPy's telnet greeting"},
	{path: []string{"MYSQL_HONEYPOT_SIGNATURES", "versions"}, honeypot: "MySQL honeypot", probe: "greeting", part: "mysql-version", pattern: func(v string) string { return `^` + regexp.QuoteMeta(v) + `$` }, weight: 0.6, why: "a MySQL server version a honeypot states, with a suffix a real server does not send"},
	{path: []string{"SSHESAME_SIGNATURES", "banners"}, honeypot: "sshesame", probe: "greeting", pattern: lineOf, example: asLine, weight: 0.15, weights: map[string]float64{"SSH-2.0-sshesame": 0.8}, why: "sshesame's SSH greeting; the bare Go greeting is also every SSH server built on Go's library"},
	{path: []string{"BLACKNET_SIGNATURES", "hassh"}, honeypot: "BlackNet", probe: "ssh-kexinit", part: "hassh-server", pattern: func(v string) string { return `^` + v + `$` }, weight: 0.2, why: "the HASSH of the SSH library BlackNet uses, which real servers use too"},
	{path: []string{"KOJONEY_SIGNATURES", "hassh"}, honeypot: "Kojoney", probe: "ssh-kexinit", part: "hassh-server", pattern: func(v string) string { return `^` + v + `$` }, weight: 0.2, why: "the HASSH of the SSH library Kojoney uses, which real servers use too"},
	{path: []string{"ELASTICPOT_SIGNATURES", "instance_names", "default"}, honeypot: "Elasticpot", probe: "http-get", pattern: jsonKey("name"), weight: 0.3, why: "Elasticpot's default node name, one of the names a real old release picks at random too"},
	{path: []string{"ELASTICPOT_SIGNATURES", "instance_names", "tpot"}, honeypot: "Elasticpot", probe: "http-get", pattern: jsonKey("name"), weight: 0.5, why: "Elasticpot's node name as T-Pot ships it"},
}

// dionaeaServerWeights raises the weight of the one computer name that is
// Dionaea's own, a generated name no installation of Windows shares; the
// others are names a real computer may well have.
var dionaeaServerWeights = map[string]float64{"HOMEUSER-3AF6FE": 0.6}

// addHoneypotPython converts the tables pyRules lists. A value is left out
// when the comments the module attaches to it and its tables do not say it
// was recorded from a running program (takenFromProgramFiles).
func (s *entrySet) addHoneypotPython(values map[string]any, notes pyNotes, rep *Report) {
	file := honeypotPyFile
	for _, r := range pyRules {
		for _, leaf := range pyLeaves(lookup(values, r.path), r.path) {
			v := leaf.value
			rep.read(file)
			if takenFromProgramFiles(r.honeypot, notes.of(leaf.path)) {
				rep.drop(file, fromProgramFiles)
				continue
			}
			weight := r.weight
			if w, ok := r.weights[v]; ok {
				weight = w
			}
			var ex []string
			if r.example != nil {
				ex = append(ex, r.example(v))
			}
			s.addSignature(honeypotPyPin, file, r.honeypot, weight, r.probe, r.part, r.pattern(v),
				fmt.Sprintf("%s %q: %s", strings.Join(r.path, "."), v, r.why), ex...)
			rep.keep(file)
		}
	}
}

// lookup walks a path of dictionary keys.
func lookup(values map[string]any, path []string) any {
	var cur any = values
	for _, k := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}

// pyLeaf is one string of a table and the path to it, the path its notes
// are filed under (pyNotes).
type pyLeaf struct {
	value string
	path  []string
}

// pyLeaves returns the strings of a value found at path: itself when it is
// one, the strings of a list, or the values of a dictionary of strings, each
// with its own path.
func pyLeaves(v any, path []string) []pyLeaf {
	switch t := v.(type) {
	case string:
		return []pyLeaf{{value: t, path: path}}
	case []any:
		var out []pyLeaf
		for i, x := range t {
			out = append(out, pyLeaves(x, extend(path, strconv.Itoa(i)))...)
		}
		return out
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []pyLeaf
		for _, k := range keys {
			out = append(out, pyLeaves(t[k], extend(path, k))...)
		}
		return out
	}
	return nil
}

// extend returns a new path of path and one more part, never sharing
// path's storage.
func extend(path []string, part string) []string {
	return append(slices.Clip(path), part)
}

// writeHoneypotPorts writes the default ports of honeypot programs as Go
// source.
func writeHoneypotPorts(path string, ports []honeypotPort) error {
	var b bytes.Buffer
	b.WriteString(`// Code generated from a collection THIRD_PARTY.md lists, with the converter in tools/convert. DO NOT EDIT.

package honeypot

// convertedPorts are the ports honeypot programs listen on by default, each
// set with the weight it lends to the assessment when two or more of its
// ports are open on one host.
var convertedPorts = []portSet{
`)
	for _, p := range ports {
		fmt.Fprintf(&b, "\t{Name: %q, Ports: %#v, Honeypot: %q, Note: %q, Weight: %v},\n", p.name, p.ports, p.honeypot, p.note, p.weight)
	}
	b.WriteString("}\n")
	src, err := format.Source(b.Bytes())
	if err != nil {
		return err
	}
	return os.WriteFile(path, src, 0o644)
}
