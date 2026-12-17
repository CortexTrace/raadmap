package main

import (
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Folders of the detection template collection the converter reads, and
// the family their entries are filed under.
const (
	templatesDetectionDir = "network/detection"
	templatesFamily       = "converted-network"
	templatesHoneypotDir  = "network/honeypot"
)

// template is the part of one detection template the converter reads.
type template struct {
	ID   string `yaml:"id"`
	Info struct {
		Name string `yaml:"name"`
		Tags string `yaml:"tags"`
	} `yaml:"info"`
	TCP     []templateRequest `yaml:"tcp"`
	Network []templateRequest `yaml:"network"`
}

// templateRequest is one request of a template: what it sends, and how
// the answer is matched.
type templateRequest struct {
	Inputs []struct {
		Data string `yaml:"data"`
		Type string `yaml:"type"`
	} `yaml:"inputs"`
	Condition string            `yaml:"matchers-condition"`
	Matchers  []templateMatcher `yaml:"matchers"`
}

// templateMatcher is one matcher of a request.
type templateMatcher struct {
	Type            string   `yaml:"type"`
	Part            string   `yaml:"part"`
	Words           []string `yaml:"words"`
	Regex           []string `yaml:"regex"`
	Binary          []string `yaml:"binary"`
	Condition       string   `yaml:"condition"`
	Negative        bool     `yaml:"negative"`
	CaseInsensitive bool     `yaml:"case-insensitive"`
	Encoding        string   `yaml:"encoding"`
}

// honeypotTemplate says where the matchers of one honeypot detection
// template are looked for, the weight a match lends, and why the place is
// right: a template sends a request of its own, and only those whose
// matched text RaadMap's own probe also draws are converted.
type honeypotTemplate struct {
	probe  string
	weight float64
	why    string
}

// honeypotTemplates are the honeypot detection templates converted, by ID.
// The weights are RaadMap's.
var honeypotTemplates = map[string]honeypotTemplate{
	"dionaea-mysql-honeypot-detect": {probe: "greeting", weight: 0.75,
		why: "the version and the fixed scramble it matches are in the server's greeting, which arrives before any request; a real server draws a new scramble for every connection"},
	"dionaea-smb-honeypot-detect": {probe: "smb1-negotiate", weight: 0.6,
		why: "the server identifier it matches is in the answer to any SMB1 NEGOTIATE; a real server's is its own"},
}

// addHoneypotTemplates converts the honeypot detection templates
// honeypotTemplates names, as honeypot signatures.
func (s *entrySet) addHoneypotTemplates(dir string, rep *Report) error {
	ids := make([]string, 0, len(honeypotTemplates))
	for id := range honeypotTemplates {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		h := honeypotTemplates[id]
		rel := templatesHoneypotDir + "/" + id + ".yaml"
		raw, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil {
			return err
		}
		rep.read(rel)
		var t template
		if err := yaml.Unmarshal(raw, &t); err != nil {
			rep.drop(rel, "the template does not read as YAML")
			continue
		}
		reqs := t.TCP
		if len(reqs) != 1 {
			rep.drop(rel, "it sends more than one request, or none over TCP")
			continue
		}
		match, _, why := templatePattern(reqs[0])
		if why != "" {
			rep.drop(rel, why)
			continue
		}
		program := templateProduct(strings.TrimSuffix(t.Info.Name, " Honeypot - Detect"))
		program, _, _ = strings.Cut(program, " ")
		s.addSignature(templatesPin, rel, program, h.weight, h.probe, "", match, fmt.Sprintf("%q: %s", t.ID, h.why))
		rep.keep(rel)
	}
	return nil
}

// addTemplates converts the network detection templates in dir. A
// template is converted when the service it detects speaks first, so that
// its answer is what RaadMap's greeting probe reads, and its matchers can
// be written as one pattern; any other is left out with the reason.
func (s *entrySet) addTemplates(dir string, rep *Report) error {
	root := filepath.Join(dir, templatesDetectionDir)
	var paths []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".yaml") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(paths)
	if err := s.addHoneypotTemplates(dir, rep); err != nil {
		return err
	}
	for _, path := range paths {
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var t template
		rep.read(rel)
		if err := yaml.Unmarshal(raw, &t); err != nil {
			rep.drop(rel, "the template does not read as YAML")
			continue
		}
		s.addTemplate(rel, t, rep)
	}
	return nil
}

// addTemplate converts one template.
func (s *entrySet) addTemplate(file string, t template, rep *Report) {
	reqs := t.TCP
	if len(reqs) == 0 {
		reqs = t.Network
	}
	if len(reqs) != 1 {
		rep.drop(file, "it sends more than one request, or none over TCP")
		return
	}
	r := reqs[0]
	for _, in := range r.Inputs {
		if in.Type != "" || strings.TrimSpace(in.Data) != "" {
			rep.drop(file, "it sends a request RaadMap's greeting probe does not")
			return
		}
	}
	match, text, why := templatePattern(r)
	if why != "" {
		rep.drop(file, why)
		return
	}
	product := templateProduct(t.Info.Name)
	if product == "" {
		rep.drop(file, "it names no product")
		return
	}
	product = s.ownName(product, "")
	if why := usable(product); why != "" {
		rep.drop(file, why)
		return
	}
	var examples []example
	if text != "" {
		examples = append(examples, example{Text: text})
	} else {
		rep.note(file, "converted without an example to check it against")
	}
	s.add(templatesFamily, outEntry{
		ID: s.ids.next(templatesFamily, product), Service: templateService(t), Probe: "greeting",
		Match: match, Product: product,
		Source:   outSource{Kind: kindThirdParty, Entry: templatesPin.entry, Detail: fmt.Sprintf("%s, %q", file, t.ID)},
		examples: examples,
	})
	rep.keep(file)
}

// templatePattern writes a request's matchers as one pattern in Go's
// syntax, with a text it must match when the matchers are words, or says
// why it cannot. Go's syntax has no look-ahead, so two required parts are
// written in either order and more than two are refused.
func templatePattern(r templateRequest) (match, example, why string) {
	var required []string
	var examples []string
	for _, m := range r.Matchers {
		if m.Negative {
			return "", "", "a matcher must not match, which one pattern cannot say"
		}
		if m.Part != "" && m.Part != "body" && m.Part != "data" && m.Part != "raw" && m.Part != "all" {
			return "", "", "a matcher reads part " + m.Part
		}
		alts, ex, why := matcherAlternatives(m)
		if why != "" {
			return "", "", why
		}
		if strings.EqualFold(m.Condition, "and") {
			required = append(required, alts...)
			examples = append(examples, ex...)
			continue
		}
		required = append(required, "(?:"+strings.Join(alts, "|")+")")
		if len(ex) > 0 {
			examples = append(examples, ex[0])
		}
	}
	if len(r.Matchers) > 1 && !strings.EqualFold(r.Condition, "and") {
		return "", "", "its matchers are alternatives over different parts"
	}
	switch len(required) {
	case 0:
		return "", "", "it has no matcher"
	case 1:
		match = required[0]
	case 2:
		match = "(?s)(?:" + required[0] + ".*" + required[1] + "|" + required[1] + ".*" + required[0] + ")"
	default:
		return "", "", "it needs more than two parts at once"
	}
	if _, err := regexp.Compile(match); err != nil {
		return "", "", "the pattern has no Go form: " + err.Error()
	}
	if len(examples) == len(required) {
		example = strings.Join(examples, "\r\n")
	}
	return match, example, ""
}

// matcherAlternatives returns the patterns one matcher accepts, and the
// literal text of each when it is a word matcher.
func matcherAlternatives(m templateMatcher) (alts, examples []string, why string) {
	prefix := ""
	if m.CaseInsensitive {
		prefix = "(?i)"
	}
	switch m.Type {
	case "word":
		for _, w := range m.Words {
			if m.Encoding == "hex" {
				b, err := hex.DecodeString(w)
				if err != nil {
					return nil, nil, "a hex word does not decode"
				}
				w = string(b)
			}
			if strings.Contains(w, "{{") {
				return nil, nil, "a word holds a template variable"
			}
			alts = append(alts, prefix+bytePattern(w))
			examples = append(examples, w)
		}
	case "binary":
		for _, h := range m.Binary {
			b, err := hex.DecodeString(h)
			if err != nil {
				return nil, nil, "a binary value does not decode"
			}
			alts = append(alts, bytePattern(string(b)))
			examples = append(examples, string(b))
		}
	case "regex":
		for _, re := range m.Regex {
			conv, err := convertPattern(re, nil)
			if err != nil {
				return nil, nil, "the pattern has no Go form: " + err.Error()
			}
			alts = append(alts, prefix+conv)
		}
		examples = nil
	default:
		return nil, nil, "a matcher of type " + m.Type
	}
	if len(alts) == 0 {
		return nil, nil, "a matcher with nothing to match"
	}
	return alts, examples, ""
}

// bytePattern quotes text for the matcher, writing every byte outside
// printable ASCII as \xNN, since the matcher reads each byte of an answer
// as one character.
func bytePattern(text string) string {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 0x20 && c < 0x7F {
			b.WriteString(regexp.QuoteMeta(string(c)))
			continue
		}
		fmt.Fprintf(&b, `\x%02X`, c)
	}
	return b.String()
}

// templateNameSuffix is the wording a template's name ends with after the
// product it detects.
var templateNameSuffix = regexp.MustCompile(`(?i)\s*(-\s*)?((service|server)\s+)?(detect(ion|ed)?|discovery|exposed)\s*$`)

// templateProduct returns the product a template's name detects.
func templateProduct(name string) string {
	name = templateNameSuffix.ReplaceAllString(strings.TrimSpace(name), "")
	return strings.TrimSpace(strings.TrimSuffix(name, " -"))
}

// templateTagsSkipped are tags of a template that name no service.
var templateTagsSkipped = map[string]bool{
	"network": true, "detect": true, "detection": true, "tcp": true, "discovery": true,
	"enum": true, "misc": true, "exposure": true, "service": true, "seclists": true,
}

// serviceName is the shape of a service name an entry may give.
var serviceName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// templateService returns the service a template detects: its first tag
// that names one.
func templateService(t template) string {
	for _, tag := range strings.Split(t.Info.Tags, ",") {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" && !templateTagsSkipped[tag] && serviceName.MatchString(tag) {
			return tag
		}
	}
	return "unknown"
}
