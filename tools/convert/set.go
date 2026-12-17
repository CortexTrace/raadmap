package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// entrySet gathers the converted entries of every collection before they
// are checked and written.
type entrySet struct {
	outDir string
	files  map[string]*outFile
	ids    idMaker
	// own maps the product names RaadMap's own database reports, in lower
	// case, to their spelling, and ownCPE maps an identifier
	// "part:vendor:product" to the own product name it belongs to.
	own    map[string]string
	ownCPE map[string]string
	// spelling maps a converted product name in lower case to the first
	// spelling met.
	spelling map[string]string
	// sshAlgorithms is the converted table of SSH algorithm releases,
	// written as Go source when it was read.
	sshAlgorithms []sshAlgorithm
	// honeypotPorts are the converted default ports of honeypot programs,
	// written as Go source when they were read.
	honeypotPorts []honeypotPort
	// signatures maps the probe, part and pattern of every honeypot
	// signature filed to its place in the family, so that two collections
	// stating the same signature give one entry.
	signatures map[string]int
}

// newEntrySet starts an empty set for the database in outDir, reading the
// product names and identifiers RaadMap's own table already holds.
func newEntrySet(outDir string) *entrySet {
	s := &entrySet{outDir: outDir, files: make(map[string]*outFile), own: map[string]string{}, ownCPE: map[string]string{}}
	s.readOwnTable()
	return s
}

// ownTable is the part of db/cpe.yaml the converter reads.
type ownTable struct {
	Products []struct {
		Product string   `yaml:"product"`
		CPE     []string `yaml:"cpe"`
	} `yaml:"products"`
}

// readOwnTable reads RaadMap's own product identifier table, so that a
// converted entry for a product RaadMap already names reports it under the
// same name.
func (s *entrySet) readOwnTable() {
	raw, err := os.ReadFile(filepath.Join(s.outDir, "cpe.yaml"))
	if err != nil {
		return
	}
	var t ownTable
	if yaml.Unmarshal(raw, &t) != nil {
		return
	}
	for _, p := range t.Products {
		s.own[strings.ToLower(p.Product)] = p.Product
		for _, id := range p.CPE {
			if _, taken := s.ownCPE[id]; !taken {
				s.ownCPE[id] = p.Product
			}
		}
	}
}

// validCPE is the shape of a product identifier the table accepts.
var validCPE = regexp.MustCompile(`^[aho]:[a-z0-9._-]+:[a-z0-9._-]+$`)

// add files one converted entry under its family.
func (s *entrySet) add(family string, e outEntry) {
	f, ok := s.files[family]
	if !ok {
		f = &outFile{Family: family}
		s.files[family] = f
	}
	f.Fingerprints = append(f.Fingerprints, e)
}

// ownName returns the name RaadMap's own database gives the product an
// entry names, found by its identifier or its spelling. A product the own
// database does not name keeps the first spelling the converter met, so
// that one product is never written two ways.
func (s *entrySet) ownName(name, cpe string) string {
	if own, ok := s.ownCPE[cpe]; ok && cpe != "" {
		return own
	}
	key := strings.ToLower(name)
	if own, ok := s.own[key]; ok {
		return own
	}
	if s.spelling == nil {
		s.spelling = make(map[string]string)
	}
	if first, ok := s.spelling[key]; ok {
		return first
	}
	s.spelling[key] = name
	return name
}

// addXML converts the XML collection in dir.
func (s *entrySet) addXML(dir string, rep *Report) error {
	files, order, err := readXMLDir(dir, rep)
	if err != nil {
		return err
	}
	for _, name := range order {
		t := xmlTargets[name]
		for _, fp := range files[name].Fingerprints {
			rep.read(name)
			s.addXMLFingerprint(name, t, fp, rep)
		}
	}
	return nil
}

// addXMLFingerprint converts one XML fingerprint into an entry for each
// probe its target lists.
func (s *entrySet) addXMLFingerprint(file string, t target, fp xmlFingerprint, rep *Report) {
	match, err := convertPattern(fp.Pattern, fp.flagsOf())
	if err != nil {
		rep.drop(file, "the pattern has no Go form: "+err.Error())
		return
	}
	values := certainValues(fp.values())
	if len(values) == 0 {
		rep.drop(file, "its source rates every name it gives uncertain")
		return
	}
	n := nameFrom(values, t.word)
	if n.product == "" {
		rep.drop(file, "it names no product, device or maker")
		return
	}
	n.product = s.ownName(n.product, n.cpe)
	if n.cpe != "" && !validCPE.MatchString(n.cpe) {
		n.cpe = ""
	}
	for _, name := range []string{n.product, n.version, n.os, n.device} {
		if why := usable(name); why != "" {
			rep.drop(file, why)
			return
		}
	}
	var examples []example
	for _, ex := range fp.Examples {
		text, ok := ex.exampleText()
		if !ok {
			continue
		}
		examples = append(examples, example{Text: text, Version: ex.expected()["service.version"]})
	}
	if len(examples) == 0 {
		rep.note(file, "converted without an example to check it against")
	}
	var details []outDetail
	if n.device != "" {
		details = append(details, outDetail{Match: match, Text: "device " + n.device, OnPart: true})
	}
	layer := t.layer
	if t.part == "" {
		layer = ""
	}
	for i, probe := range t.probes {
		id := s.ids.next(t.family, n.product)
		if i > 0 {
			id = s.ids.next(t.family, n.product+" "+probe)
		}
		var entryDetails []outDetail
		if t.part != "" {
			entryDetails = details
		}
		s.add(t.family, outEntry{
			ID: id, Service: t.service, Probe: probe, Part: t.part, Layer: layer,
			Match: match, Product: n.product, Version: n.version, OS: n.os, Details: entryDetails,
			Source: outSource{Kind: kindThirdParty, Entry: xmlPin.entry,
				Detail: fmt.Sprintf("%s, %q", file, strings.TrimSpace(fp.Description))},
			examples: examples, cpe: n.cpe,
		})
	}
	rep.keep(file)
}

// write writes every family file, the converted product identifier rows
// and the examples file.
func (s *entrySet) write() error {
	old, err := filepath.Glob(filepath.Join(s.outDir, "converted-*.yaml"))
	if err != nil {
		return err
	}
	for _, path := range old {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if s.honeypotPorts != nil {
		root := filepath.Dir(filepath.Clean(s.outDir))
		if err := writeHoneypotPorts(filepath.Join(root, honeypotPortsOut), s.honeypotPorts); err != nil {
			return err
		}
	}
	if s.sshAlgorithms != nil {
		root := filepath.Dir(filepath.Clean(s.outDir))
		if err := writeSSHAlgorithms(filepath.Join(root, sshAlgorithmsOut), s.sshAlgorithms); err != nil {
			return err
		}
	}
	examples := make(map[string][]example)
	for _, f := range sortFiles(s.files) {
		if len(f.Fingerprints) == 0 {
			continue
		}
		for _, e := range f.Fingerprints {
			examples[e.ID] = e.examples
		}
		if err := writeYAML(filepath.Join(s.outDir, f.Family+".yaml"), familyHeader(f.Family), f); err != nil {
			return err
		}
	}
	if err := writeYAML(filepath.Join(s.outDir, "cpe-converted.yaml"), cpeHeader, s.cpeRows()); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(s.outDir, "testdata"), 0o755); err != nil {
		return err
	}
	return writeYAML(filepath.Join(s.outDir, "testdata", "converted-examples.yaml"), examplesHeader, examples)
}

// writeYAML writes v as YAML under a comment header.
func writeYAML(path, header string, v any) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.WriteString(f, header); err != nil {
		return err
	}
	enc := yaml.NewEncoder(f)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return err
	}
	return enc.Close()
}

// familyHeader is the comment at the top of a converted family file.
func familyHeader(family string) string {
	return "# " + family + ": fingerprints converted from a permissively licensed collection\n" +
		"# listed in THIRD_PARTY.md, as each entry's source records. tools/convert\n" +
		"# makes this file; do not edit it by hand. RaadMap's own entries are tried\n" +
		"# before these, so where both match an answer RaadMap's own wins.\n"
}

// cpeHeader is the comment at the top of db/cpe-converted.yaml.
const cpeHeader = `# Product identifiers of the converted fingerprints.
#
# Every product a db/converted-*.yaml file reports has a row here, in the
# layout of db/cpe.yaml. An identifier is the one the converted collection
# itself gives for the product; it was not checked against the dictionary
# the way the rows of db/cpe.yaml were. A product RaadMap's own table
# already lists is not repeated here: the converted entry reports it under
# the own table's name. tools/convert makes this file; do not edit it by
# hand.
`

// examplesHeader is the comment at the top of the examples file.
const examplesHeader = `# The example texts of each converted fingerprint, by entry ID, with the
# version each must give. db/converted_test.go wraps every text in the
# answer of the probe the entry is written for and requires RaadMap's
# matcher to find the entry in it. tools/convert makes this file; do not
# edit it by hand.
`

// cpeFile is the layout of db/cpe-converted.yaml.
type cpeFile struct {
	Dictionary cpeDictionary `yaml:"dictionary"`
	Products   []cpeRow      `yaml:"products"`
}

// cpeDictionary says where the converted identifiers came from.
type cpeDictionary struct {
	Name    string `yaml:"name"`
	URL     string `yaml:"url"`
	Checked string `yaml:"checked"`
}

// cpeRow is one product row.
type cpeRow struct {
	Product string   `yaml:"product"`
	CPE     []string `yaml:"cpe,omitempty"`
	None    string   `yaml:"none,omitempty"`
}

// convertedChecked is the date the pinned collections were read.
const convertedChecked = "2026-12-17"

// cpeRows builds the product rows for every converted product RaadMap's
// own table does not list.
func (s *entrySet) cpeRows() cpeFile {
	ids := make(map[string]string)
	for _, f := range s.files {
		for _, e := range f.Fingerprints {
			if _, own := s.own[strings.ToLower(e.Product)]; own || e.Honeypot != "" {
				continue
			}
			if cur, seen := ids[e.Product]; !seen || (cur == "" && e.cpe != "" && !strings.Contains(e.Product, "$")) {
				if strings.Contains(e.Product, "$") {
					ids[e.Product] = ""
				} else {
					ids[e.Product] = e.cpe
				}
			}
		}
	}
	names := make([]string, 0, len(ids))
	for name := range ids {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	out := cpeFile{Dictionary: cpeDictionary{
		Name: "Identifiers given by the converted collections", Checked: convertedChecked,
		URL: "https://github.com/CortexTrace/raadmap/blob/main/THIRD_PARTY.md",
	}}
	seen := make(map[string]bool)
	for _, name := range names {
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		row := cpeRow{Product: name}
		switch {
		case ids[name] != "":
			row.CPE = []string{ids[name]}
		case strings.Contains(name, "$"):
			row.None = "the name is text the service sends"
		default:
			row.None = "the converted collection gives no identifier"
		}
		out.Products = append(out.Products, row)
	}
	return out
}

// Report counts what the converter read, kept and left out, by source file.
type Report struct {
	reads, keeps map[string]int
	drops        map[string]map[string]int
	notes        map[string]map[string]int
	files        []string
	skipped      map[string]string
}

// read counts one fingerprint read from file.
func (r *Report) read(file string) { r.bump(&r.reads, file) }

// keep counts one fingerprint of file converted.
func (r *Report) keep(file string) { r.bump(&r.keeps, file) }

// bump adds one to file's count in m.
func (r *Report) bump(m *map[string]int, file string) {
	if *m == nil {
		*m = make(map[string]int)
	}
	if r.reads[file] == 0 && m == &r.reads {
		r.files = append(r.files, file)
	}
	(*m)[file]++
}

// drop counts one fingerprint of file left out, and why.
func (r *Report) drop(file, why string) {
	if r.drops == nil {
		r.drops = make(map[string]map[string]int)
	}
	if r.drops[file] == nil {
		r.drops[file] = make(map[string]int)
	}
	r.drops[file][why]++
}

// skippedFile records a whole file the converter does not read.
func (r *Report) skippedFile(file, why string) {
	if r.skipped == nil {
		r.skipped = make(map[string]string)
	}
	r.skipped[file] = why
}

// print writes the report.
func (r *Report) print(w io.Writer) {
	total, kept := 0, 0
	for _, f := range r.files {
		total += r.reads[f]
		kept += r.keeps[f]
		fmt.Fprintf(w, "%-28s read %4d, converted %4d\n", f, r.reads[f], r.keeps[f])
		var reasons []string
		for why := range r.drops[f] {
			reasons = append(reasons, why)
		}
		sort.Strings(reasons)
		for _, why := range reasons {
			fmt.Fprintf(w, "%-28s   left out %4d: %s\n", "", r.drops[f][why], why)
		}
		for remark, n := range r.notes[f] {
			fmt.Fprintf(w, "%-28s   %4d %s\n", "", n, remark)
		}
	}
	var skipped []string
	for f := range r.skipped {
		skipped = append(skipped, f)
	}
	sort.Strings(skipped)
	for _, f := range skipped {
		fmt.Fprintf(w, "%-28s not read: %s\n", f, r.skipped[f])
	}
	fmt.Fprintf(w, "in all: read %d, converted %d\n", total, kept)
}

// note counts one fingerprint of file that was converted with a remark.
func (r *Report) note(file, remark string) {
	if r.notes == nil {
		r.notes = make(map[string]map[string]int)
	}
	if r.notes[file] == nil {
		r.notes[file] = make(map[string]int)
	}
	r.notes[file][remark]++
}

// unkeep takes back the count of one fingerprint of file that verify left
// out after it was converted.
func (r *Report) unkeep(file string) {
	if r.keeps[file] > 0 {
		r.keeps[file]--
	}
}

// leastCertainty is the certainty below which a source's own rating says
// its name is a guess. RaadMap names what it finds without a certainty, so
// such an entry would report a guess as a fact: a TLS fingerprint the
// source rates 0.3 because Java's own TLS stack shares it would name an
// offensive tool on every Java server.
const leastCertainty = 0.5

// certainValues returns the values of a fingerprint without those of each
// namespace its source rates below leastCertainty ("service", "hw", "os":
// each carries its own "<namespace>.certainty"). The service a TLS
// fingerprint names is dropped when the source rates it 0.3, and so is a
// device name rated 0.25, while a certain name beside them is kept. It
// returns nil when nothing certain is left.
func certainValues(values map[string]string) map[string]string {
	doubted := make(map[string]bool)
	for name, raw := range values {
		namespace, ok := strings.CutSuffix(name, ".certainty")
		if !ok {
			continue
		}
		if certainty, err := strconv.ParseFloat(raw, 64); err == nil && certainty < leastCertainty {
			doubted[namespace] = true
		}
	}
	out := make(map[string]string, len(values))
	for name, v := range values {
		namespace, _, _ := strings.Cut(name, ".")
		if !doubted[namespace] {
			out[name] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
