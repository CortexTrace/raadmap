package main

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// The files of the SSH audit tool the converter reads, from the top of its
// checkout.
const (
	sshSoftwareFile   = "src/ssh_audit/software.py"
	sshProductFile    = "src/ssh_audit/product.py"
	sshAlgorithmsFile = "src/ssh_audit/ssh2_kexdb.py"
)

// sshAlgorithmsOut is the Go file the converter writes the algorithm
// table into.
const sshAlgorithmsOut = "internal/probe/sshmsg/converted_algorithms.go"

// addSSH converts the SSH audit tool's knowledge of server software: the
// patterns that read the product and version from an identification
// string's software field, and the table of the releases of OpenSSH,
// Dropbear and libssh in which each key exchange, host key, cipher and
// message authentication algorithm first appeared, was switched off by
// default and was removed.
func (s *entrySet) addSSH(dir string, rep *Report) error {
	products, err := sshProducts(filepath.Join(dir, sshProductFile))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dir, sshSoftwareFile))
	if err != nil {
		return err
	}
	for _, sw := range sshSoftwarePatterns(string(raw), products) {
		rep.read(sshSoftwareFile)
		s.addSSHSoftware(sw, rep)
	}
	table, err := os.ReadFile(filepath.Join(dir, sshAlgorithmsFile))
	if err != nil {
		return err
	}
	algorithms := sshAlgorithmTable(string(table))
	for range algorithms {
		rep.read(sshAlgorithmsFile)
		rep.keep(sshAlgorithmsFile)
	}
	s.sshAlgorithms = algorithms
	return nil
}

// sshProductConstant reads one product constant, `OpenSSH = 'OpenSSH'`.
var sshProductConstant = regexp.MustCompile(`(?m)^\s+(\w+) = '([^']+)'$`)

// sshProducts reads the names of the products the tool knows.
func sshProducts(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, m := range sshProductConstant.FindAllStringSubmatch(string(raw), -1) {
		out[m[1]] = m[2]
	}
	return out, nil
}

// sshSoftware is one pattern of the tool's software parser: the pattern
// the software field is matched against, and the maker and product it
// names. The first group of every pattern is the version.
type sshSoftware struct {
	pattern string
	vendor  string
	product string
}

// Lines of the software parser: a pattern tried on the software field,
// and the maker and product the lines below it name.
var (
	sshMatchLine    = regexp.MustCompile(`mx = re\.match\(r'(\^[^']+)', software\)`)
	sshVendorAndPro = regexp.MustCompile(`v, p = (None|'[^']*'), (Product\.\w+|'[^']*')`)
	sshClsProduct   = regexp.MustCompile(`return cls\((None|'[^']*'|v), (Product\.\w+|p),`)
)

// sshSoftwarePatterns reads the patterns of the software parser in order,
// each with the maker and product named before its next pattern.
func sshSoftwarePatterns(src string, products map[string]string) []sshSoftware {
	parse := src[strings.Index(src, "def parse("):]
	starts := sshMatchLine.FindAllStringSubmatchIndex(parse, -1)
	var out []sshSoftware
	for i, m := range starts {
		end := len(parse)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		block := parse[m[1]:end]
		sw := sshSoftware{pattern: parse[m[2]:m[3]]}
		if vp := sshVendorAndPro.FindStringSubmatch(block); vp != nil {
			sw.vendor, sw.product = pyValue(vp[1], products), pyValue(vp[2], products)
		}
		if cp := sshClsProduct.FindStringSubmatch(block); cp != nil && strings.HasPrefix(cp[2], "Product.") {
			sw.product = pyValue(cp[2], products)
			if cp[1] == "None" {
				sw.vendor = ""
			}
		}
		// The parser clears the maker of the products it names by their
		// own name ("v = None" after the assignment).
		if strings.Contains(block, "\n            v = None\n") {
			sw.vendor = ""
		}
		out = append(out, sw)
	}
	return out
}

// pyValue reads a Python literal of the parser: a quoted string, None, or
// a product constant.
func pyValue(v string, products map[string]string) string {
	switch {
	case v == "None":
		return ""
	case strings.HasPrefix(v, "Product."):
		return products[strings.TrimPrefix(v, "Product.")]
	default:
		return strings.Trim(v, "'")
	}
}

// addSSHSoftware converts one software pattern into an entry on the
// software field of the SSH greeting.
func (s *entrySet) addSSHSoftware(sw sshSoftware, rep *Report) {
	file := sshSoftwareFile
	if sw.product == "" {
		rep.drop(file, "it names no product")
		return
	}
	// The parser's patterns read a version that ends in a digit and leave
	// what follows it (a patch level, a comment) to code; the converted
	// entry keeps the pattern and reads the version from its first group.
	match, err := convertPattern(sw.pattern, []string{flagLines})
	if err != nil {
		rep.drop(file, "the pattern has no Go form: "+err.Error())
		return
	}
	name := s.ownName(withMaker(sw.vendor, sw.product), "")
	ex := sshExample(sw.pattern)
	s.add("converted-ssh", outEntry{
		ID: s.ids.next("converted-ssh", name), Service: "ssh", Probe: "greeting", Part: "ssh-software",
		Match: match, Product: name, Version: "$1",
		Source: outSource{Kind: kindThirdParty, Entry: sshPin.entry,
			Detail: fmt.Sprintf("%s, the software parser's pattern %q", file, sw.pattern)},
		examples: []example{ex},
	})
	rep.keep(file)
}

// sshExample makes an example text for a software pattern, from its fixed
// prefix and a version, since the parser carries no examples of its own.
func sshExample(pattern string) example {
	prefix := strings.TrimPrefix(pattern, "^")
	if i := strings.IndexAny(prefix, `[(\`); i >= 0 {
		// A class of separators after the name ("[_\.-]+") is
		// satisfied by its first character.
		if rest := prefix[i:]; strings.HasPrefix(rest, "[") && len(rest) > 1 && rest[1] != '\\' && rest[1] != '^' {
			prefix = prefix[:i] + rest[1:2]
		} else {
			prefix = prefix[:i]
		}
	}
	return example{Text: prefix + "1.2.3", Version: "1.2.3"}
}

// sshAlgorithm is one row of the algorithm table: for each of three
// implementations, the release an algorithm first appeared in, the one
// that switched it off by default and the one that removed it.
type sshAlgorithm struct {
	kind, name                                     string
	openSSHAdded, openSSHDisabled, openSSHRemoved  string
	dropbearAdded, dropbearDisabled, dropbearGone  string
	libSSHAdded, libSSHDisabled, libSSHRemovedFrom string
}

// Lines of the algorithm table: the start of a kind, and one algorithm
// with the first list of its row (the releases).
var (
	sshKindLine      = regexp.MustCompile(`^\s+'(kex|key|enc|mac)': \{`)
	sshAlgorithmLine = regexp.MustCompile(`^\s+'([^']+)':\s+\[\[([^\]]*)\]`)
	sshQuoted        = regexp.MustCompile(`'([^']*)'|None`)
)

// sshAlgorithmTable reads the table of algorithms by kind.
func sshAlgorithmTable(src string) []sshAlgorithm {
	var out []sshAlgorithm
	kind := ""
	for _, line := range strings.Split(src, "\n") {
		if m := sshKindLine.FindStringSubmatch(line); m != nil {
			kind = m[1]
			continue
		}
		m := sshAlgorithmLine.FindStringSubmatch(line)
		if m == nil || kind == "" {
			continue
		}
		a := sshAlgorithm{kind: kind, name: m[1]}
		var fields []string
		for _, q := range sshQuoted.FindAllStringSubmatch(m[2], -1) {
			fields = append(fields, q[1])
		}
		for i, f := range fields {
			for _, v := range strings.Split(f, ",") {
				// The table writes a Dropbear release with "d" in front, a
				// libssh release with "l1", and marks with "C" a release
				// whose client alone has the algorithm, which says
				// nothing of a server.
				v = strings.TrimSpace(v)
				switch {
				case v == "" || strings.HasSuffix(v, "C"):
				case strings.HasPrefix(v, "d"):
					setStage(i, v[1:], &a.dropbearAdded, &a.dropbearDisabled, &a.dropbearGone)
				case strings.HasPrefix(v, "l1"):
					setStage(i, v[2:], &a.libSSHAdded, &a.libSSHDisabled, &a.libSSHRemovedFrom)
				default:
					setStage(i, v, &a.openSSHAdded, &a.openSSHDisabled, &a.openSSHRemoved)
				}
			}
		}
		out = append(out, a)
	}
	return out
}

// setStage files version v as the release an algorithm was added in
// (stage 0), switched off in (1) or removed in (2).
func setStage(stage int, v string, added, disabled, removed *string) {
	switch stage {
	case 0:
		*added = v
	case 1:
		*disabled = v
	case 2:
		*removed = v
	}
}

// writeSSHAlgorithms writes the algorithm table as Go source.
func writeSSHAlgorithms(path string, algorithms []sshAlgorithm) error {
	sort.Slice(algorithms, func(i, j int) bool {
		if algorithms[i].kind != algorithms[j].kind {
			return algorithms[i].kind < algorithms[j].kind
		}
		return algorithms[i].name < algorithms[j].name
	})
	var b bytes.Buffer
	b.WriteString(`// Code generated from a collection THIRD_PARTY.md lists, with the converter in tools/convert. DO NOT EDIT.

package sshmsg

// convertedAlgorithms gives, for each algorithm an SSH server may offer in
// its key exchange initialisation, the releases of OpenSSH, Dropbear and
// libssh in which it first appeared, was switched off by default and was
// removed. An empty string means the table records no such release.
var convertedAlgorithms = map[AlgorithmKey]Releases{
`)
	for _, a := range algorithms {
		fmt.Fprintf(&b, "\t{Kind: %q, Name: %q}: {OpenSSH: Stages{%q, %q, %q}, Dropbear: Stages{%q, %q, %q}, LibSSH: Stages{%q, %q, %q}},\n",
			a.kind, a.name, a.openSSHAdded, a.openSSHDisabled, a.openSSHRemoved,
			a.dropbearAdded, a.dropbearDisabled, a.dropbearGone, a.libSSHAdded, a.libSSHDisabled, a.libSSHRemovedFrom)
	}
	b.WriteString("}\n")
	src, err := format.Source(b.Bytes())
	if err != nil {
		return err
	}
	return os.WriteFile(path, src, 0o644)
}
