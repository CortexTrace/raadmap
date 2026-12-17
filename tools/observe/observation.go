package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/scan"
	"github.com/cortextrace/raadmap/internal/terminal"
)

// Draft generation limits.
const (
	// literalPrefixBytes is how much of a version-less answer a draft regex
	// anchors on.
	literalPrefixBytes = 12
	// dateLayout is the observation date format.
	dateLayout = "2006-01-02"
)

// httpStatusPrefix starts an HTTP status line.
const httpStatusPrefix = "HTTP/"

// versionToken finds a dotted version number in a line.
var versionToken = regexp.MustCompile(`\d+(?:\.\d+)+`)

// productWord finds the word just before a version, as in "nginx/1.27.3".
var productWord = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_-]*)[/ _:v]*$`)

// observation is the file the collector writes. It is a record of what one
// exact build said, kept under db/observations/ as provenance.
type observation struct {
	Image     string              `yaml:"image"`
	Version   string              `yaml:"version,omitempty"`
	Date      string              `yaml:"date"`
	Collector string              `yaml:"collector"`
	Family    string              `yaml:"family"`
	Setup     *setup              `yaml:"setup,omitempty"`
	TLS       *tlsSummary         `yaml:"tls,omitempty"`
	Detail    *detail             `yaml:"detail,omitempty"`
	Answers   []answer            `yaml:"answers"`
	Matches   []match             `yaml:"matches"`
	Drafts    []fingerprint.Entry `yaml:"drafts"`
}

// setup records how the container was started, so an observation can be
// repeated. Environment values are left out: only the names are kept, in
// case a value is a throwaway password.
type setup struct {
	Port     int      `yaml:"port"`
	UDP      bool     `yaml:"udp,omitempty"`
	Caps     []string `yaml:"capabilities,omitempty"`
	Platform string   `yaml:"platform,omitempty"`
	Command  []string `yaml:"command,omitempty"`
	EnvKeys  []string `yaml:"env_keys,omitempty"`
	Mounts   []string `yaml:"mounts,omitempty"`
}

// newSetup builds the setup record from the command line.
func newSetup(c config) *setup {
	st := &setup{Port: c.port, UDP: c.udp, Caps: c.caps, Platform: c.platform, Command: c.cmd}
	for _, e := range c.env {
		key, _, _ := strings.Cut(e, "=")
		st.EnvKeys = append(st.EnvKeys, key)
	}
	for _, m := range c.mounts {
		_, inside, _ := strings.Cut(m, ":")
		st.Mounts = append(st.Mounts, inside)
	}
	return st
}

// tlsSummary is the TLS part of an observation.
type tlsSummary struct {
	Version     string `yaml:"version"`
	CipherSuite string `yaml:"cipher_suite"`
	KeyExchange string `yaml:"key_exchange,omitempty"`
	ALPN        string `yaml:"alpn,omitempty"`
	KeyType     string `yaml:"certificate_key_type,omitempty"`
	KeyBits     int    `yaml:"certificate_key_bits,omitempty"`
}

// detail records what RaadMap's detail stage made of the answers, so a
// reader sees what a scan of this build would report beyond product and
// version. It is derived from the answers below, never the other way round.
// SSH and HTTP are held as generic maps so they are written with the field
// names of the scan output (see jsonShape).
type detail struct {
	Info string         `yaml:"info,omitempty"`
	SSH  map[string]any `yaml:"ssh,omitempty"`
	HTTP map[string]any `yaml:"http,omitempty"`
}

// newDetail returns the detail of an identification, or nil when the
// detail stage found nothing to add.
func newDetail(id scan.Identification) *detail {
	if id.Info == "" && id.SSH == nil && id.HTTP == nil {
		return nil
	}
	d := &detail{Info: id.Info}
	if id.SSH != nil {
		d.SSH = jsonShape(id.SSH)
	}
	if id.HTTP != nil {
		d.HTTP = jsonShape(id.HTTP)
	}
	return d
}

// jsonShape converts a value to the map its JSON form describes, so the
// observation uses the same field names as RaadMap's JSON output.
func jsonShape(v any) map[string]any {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var shape map[string]any
	if err := json.Unmarshal(raw, &shape); err != nil {
		return nil
	}
	return shape
}

// answer is one probe's reply, quoted the same way as scan evidence.
type answer struct {
	Probe string `yaml:"probe"`
	TLS   bool   `yaml:"tls,omitempty"`
	Bytes int    `yaml:"bytes"`
	Data  string `yaml:"data"`
}

// match is a current database entry that recognised an answer.
type match struct {
	Probe   string `yaml:"probe"`
	ID      string `yaml:"fingerprint_id"`
	Product string `yaml:"product"`
	Version string `yaml:"version,omitempty"`
	Generic bool   `yaml:"generic,omitempty"`
}

// defaultKeepBytes is how much of each answer the observation keeps unless
// -keep says otherwise.
const defaultKeepBytes = 1024

// dottedQuad finds IPv4 addresses written in dotted decimal, bounded so
// that a longer dotted version number is not taken for one.
var dottedQuad = regexp.MustCompile(`(?:^|[^0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:[^0-9.]|\.[^0-9]|\.?$)`)

// maskPrivateAddresses replaces every digit of a private, shared or
// link-local IPv4 address in an answer with "0". Services quote the
// container network's addresses (a NATS INFO line names the client's
// address, for example); an observation file must never record an
// address other than loopback. The length is kept, so binary length
// fields in the answer stay valid for replay.
func maskPrivateAddresses(data []byte) []byte {
	out := append([]byte(nil), data...)
	for _, m := range dottedQuad.FindAllSubmatchIndex(data, -1) {
		addr, err := netip.ParseAddr(string(data[m[2]:m[3]]))
		if err != nil || !(addr.IsPrivate() || addr.IsLinkLocalUnicast() || sharedAddressSpace.Contains(addr)) {
			continue
		}
		for i := m[2]; i < m[3]; i++ {
			if out[i] != '.' {
				out[i] = '0'
			}
		}
	}
	return out
}

// sharedAddressSpace is the carrier-grade NAT range of RFC 6598.
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// buildObservation turns an identification into the observation record.
func buildObservation(c config, ref, version string, id scan.Identification, fdb *fingerprint.DB) observation {
	obs := observation{
		Image:     ref,
		Version:   version,
		Date:      time.Now().UTC().Format(dateLayout),
		Collector: "tools/observe " + probe.Version,
		Family:    c.family,
		Setup:     newSetup(c),
	}
	if id.TLS != nil {
		obs.TLS = &tlsSummary{Version: id.TLS.Version, CipherSuite: id.TLS.CipherSuite, KeyExchange: id.TLS.KeyExchange, ALPN: id.TLS.ALPN}
		if c := id.TLS.Certificate; c != nil {
			obs.TLS.KeyType, obs.TLS.KeyBits = c.KeyType, c.KeyBits
		}
	}
	obs.Detail = newDetail(id)
	for i, r := range id.Responses {
		if len(r.Data) == 0 {
			continue
		}
		r.Data = maskPrivateAddresses(r.Data)
		data := r.Data
		if len(data) > c.keep {
			data = data[:c.keep]
		}
		obs.Answers = append(obs.Answers, answer{Probe: r.Probe, TLS: r.TLS, Bytes: len(r.Data), Data: output.Quote(data)})
		m, ok := fdb.Match(r.Probe, r.Data)
		if ok {
			obs.Matches = append(obs.Matches, match{Probe: r.Probe, ID: m.ID, Product: m.Product, Version: m.Version, Generic: m.Generic})
		}
		if !ok || m.Generic {
			obs.Drafts = append(obs.Drafts, draft(c, ref, i, r))
			obs.Drafts = append(obs.Drafts, pageDrafts(c, ref, i, r)...)
		}
	}
	return obs
}

// Greeting prefixes that name the protocol of a server that speaks first.
var greetingServices = []struct{ prefix, service string }{
	{"SSH-", "ssh"}, {"RFB ", "vnc"}, {"* OK", "imap"}, {"+OK", "pop3"}, {"INFO {", "nats"},
}

// serviceFor guesses the protocol from the probe that drew the answer, or
// for a greeting from its first bytes.
func serviceFor(r probe.Response) string {
	if p, ok := probe.ByID(r.Probe); ok && p.Service != "" {
		return p.Service
	}
	if d, ok := probe.DatagramByID(r.Probe); ok && d.Service != "" {
		return d.Service
	}
	for _, g := range greetingServices {
		if strings.HasPrefix(string(r.Data), g.prefix) {
			return g.service
		}
	}
	return "unknown"
}

// draft proposes a fingerprint for an answer. When a line carries a dotted
// version the regex anchors on the text before it and captures the version;
// otherwise it anchors on the answer's first bytes. A contributor checks
// every draft before it enters the database.
func draft(c config, ref string, index int, r probe.Response) fingerprint.Entry {
	e := fingerprint.Entry{
		ID:      fmt.Sprintf("%s-draft-%d", c.family, index),
		Service: serviceFor(r),
		Probe:   r.Probe,
		Product: "REVIEW",
		Source:  fingerprint.Source{Kind: fingerprint.KindObserved, Image: ref, Detail: "draft from tools/observe; review before merging"},
	}
	for _, line := range strings.Split(string(r.Data), "\n") {
		if strings.HasPrefix(line, httpStatusPrefix) {
			// The protocol version on a status line says nothing about the product.
			continue
		}
		loc := versionToken.FindStringIndex(line)
		if loc == nil {
			continue
		}
		prefix := line[:loc[0]]
		e.Match = regexLiteral([]byte(prefix)) + `(\d+(?:\.\d+)+)`
		e.Version = "$1"
		if w := productWord.FindStringSubmatch(prefix); w != nil {
			e.Product = w[1]
		}
		return e
	}
	head := r.Data
	if len(head) > literalPrefixBytes {
		head = head[:literalPrefixBytes]
	}
	e.Match = "^" + regexLiteral(head)
	return e
}

// regexLiteral writes bytes as a Go regex that matches them exactly:
// printable characters are quoted, everything else becomes \xNN.
func regexLiteral(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= ' ' && c <= '~' {
			sb.WriteString(regexp.QuoteMeta(string(c)))
			continue
		}
		fmt.Fprintf(&sb, `\x%02x`, c)
	}
	return sb.String()
}

// write emits the observation as YAML, under a header that says what the
// file is and that a contributor checks its drafts.
func (o observation) write(w io.Writer) error {
	terminal.WriteLines(w,
		"# Observation by RaadMap's collector. Answers are quoted from the service",
		"# itself (untrusted). A contributor checks each draft before it moves into",
		fmt.Sprintf("# db/%s.yaml with source {kind: observed, image: %s}.", o.Family, o.Image))
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(o); err != nil {
		return err
	}
	return enc.Close()
}
