package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/scan"
)

// The reference documentation, docs/REFERENCE.md, is written by hand around
// blocks that are generated here from the option table, the timing
// templates and the refusals. This file generates the blocks and fails
// when the page on disk no longer matches, so the page cannot describe an
// option, a default or a value that the program does not have. Rewrite the
// blocks with:
//
//	RAADMAP_UPDATE_REFERENCE=1 go test -run TestReferenceIsCurrent ./internal/cli/

// Where the page is, and how its generated blocks are marked.
const (
	referencePath = "../../docs/REFERENCE.md"
	updateEnv     = "RAADMAP_UPDATE_REFERENCE"
	blockStart    = "<!-- generated: %s. Do not edit by hand: see internal/cli/reference_test.go -->"
	blockEnd      = "<!-- end generated: %s -->"
)

// topicBlocks names the generated block of each help topic.
var topicBlocks = map[topic]string{
	topicTargets:   "options-targets",
	topicPorts:     "options-ports",
	topicDiscovery: "options-discovery",
	topicIdentify:  "options-identify",
	topicTiming:    "options-timing",
	topicOutput:    "options-output",
	topicOther:     "options-other",
}

// referenceBlocks returns every generated block by name.
func referenceBlocks() map[string]string {
	blocks := map[string]string{
		"timing-templates": templatesBlock(),
		"spellings":        spellingsBlock(),
		"refused":          refusedBlock(),
	}
	for t, name := range topicBlocks {
		blocks[name] = optionsBlock(t)
	}
	return blocks
}

// code wraps text as inline code.
func code(text string) string {
	return "`" + text + "`"
}

// codeAll wraps each item as inline code and joins them with commas.
func codeAll(items []string) string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = code(item)
	}
	return strings.Join(out, ", ")
}

// defaultOf states an option's default for the reference.
func defaultOf(s *spec) string {
	switch {
	case s.def != "":
		return code(s.def)
	case s.kind == flag || s.kind == count:
		return "off"
	default:
		return "none"
	}
}

// optionsBlock describes every option of one topic: its spellings, what
// it does, its default and an example.
func optionsBlock(t topic) string {
	var b strings.Builder
	for _, s := range allSpecs() {
		if s.topic != t {
			continue
		}
		fmt.Fprintf(&b, "#### %s\n\n%s\n\n", codeAll(spellings(s.short, s.long, s.kind, s.arg)), s.help)
		fmt.Fprintf(&b, "- Default: %s\n- Example: %s\n\n", defaultOf(s), code(exampleOf(s)))
	}
	return strings.TrimRight(b.String(), "\n")
}

// templatesBlock is the table of timing templates with their exact values.
func templatesBlock() string {
	var b strings.Builder
	b.WriteString("| `-T` | Name | Also accepted | Rate a second | Attempts in flight | Identified at once | Connection timeout | Retries | Retry sample | Probe timeout | Greeting wait | Port budget |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, t := range templates {
		inFlight := t.Concurrency
		if inFlight == 0 {
			inFlight = scan.AutoConcurrency(t.Rate, t.ConnectTimeout)
		}
		sample := "every silent port"
		if t.RetrySample > 0 {
			sample = fmt.Sprintf("%d ports", t.RetrySample)
		}
		fmt.Fprintf(&b, "| %d | `%s` | `%s` | %d | %d | %d | %s | %d | %s | %s | %s | %s |\n",
			t.Number, t.Name, t.Alias, t.Rate, inFlight, t.IdentifyConcurrency, t.ConnectTimeout,
			t.MaxRetries, sample, t.ProbeTimeout, t.GreetingWait, t.PortBudget)
	}
	b.WriteString("\n")
	for _, t := range templates {
		fmt.Fprintf(&b, "- `-T%d` (`%s`): %s.\n", t.Number, t.Name, t.Summary)
	}
	return strings.TrimRight(b.String(), "\n")
}

// dashed puts the dashes on spellings: one for letter forms, two for long
// names.
func dashed(names []string, dashes string) []string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = dashes + name
	}
	return out
}

// spellingsBlock is the table of every accepted spelling.
func spellingsBlock() string {
	var b strings.Builder
	b.WriteString("| RaadMap's option | Letter forms | Other names | Value |\n|---|---|---|---|\n")
	for _, s := range allSpecs() {
		own, others := "", ""
		if len(s.long) > 0 {
			own = code("--" + s.long[0])
			others = codeAll(dashed(s.long[1:], "--"))
		}
		letters := codeAll(dashed(s.short, "-"))
		val := ""
		switch s.kind {
		case value:
			val = code(s.arg)
		case joined:
			val = code(s.arg) + ", joined on or left out"
		case count:
			val = "may be repeated"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", own, letters, others, val)
	}
	return strings.TrimRight(b.String(), "\n")
}

// refusedBlock lists what RaadMap refuses, by kind, with the reason and
// what to use in its place.
func refusedBlock() string {
	var b strings.Builder
	for _, h := range refusalHeadings {
		fmt.Fprintf(&b, "**%s**\n\n| Spellings | What they ask for | What RaadMap offers |\n|---|---|---|\n", h.heading)
		for i := range refusals {
			r := &refusals[i]
			if r.class != h.class {
				continue
			}
			all := append(dashed(r.short, "-"), dashed(r.long, "--")...)
			fmt.Fprintf(&b, "| %s | %s | %s |\n", codeAll(all), r.what, r.instead)
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// blockPattern matches one generated block of the page, markers included.
func blockPattern(name string) *regexp.Regexp {
	start := regexp.QuoteMeta(fmt.Sprintf(blockStart, name))
	end := regexp.QuoteMeta(fmt.Sprintf(blockEnd, name))
	return regexp.MustCompile(`(?s)` + start + `\n.*?` + end)
}

func TestReferenceIsCurrent(t *testing.T) {
	page, err := os.ReadFile(referencePath)
	if err != nil {
		t.Fatalf("the reference documentation is missing: %v", err)
	}
	text := string(page)
	for name, body := range referenceBlocks() {
		pattern := blockPattern(name)
		if !pattern.MatchString(text) {
			t.Errorf("docs/REFERENCE.md has no generated block %q", name)
			continue
		}
		want := fmt.Sprintf(blockStart, name) + "\n" + body + "\n" + fmt.Sprintf(blockEnd, name)
		text = pattern.ReplaceAllLiteralString(text, want)
	}
	if text == string(page) {
		return
	}
	if os.Getenv(updateEnv) == "" {
		t.Fatalf("docs/REFERENCE.md no longer matches the option table; rewrite its generated blocks with %s=1 go test -run TestReferenceIsCurrent ./internal/cli/", updateEnv)
	}
	if err := os.WriteFile(referencePath, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Log("docs/REFERENCE.md rewritten")
}

func TestReferenceIsPlainProse(t *testing.T) {
	page, err := os.ReadFile(referencePath)
	if err != nil {
		t.Fatal(err)
	}
	for n, line := range strings.Split(string(page), "\n") {
		if strings.ContainsRune(line, '—') || strings.ContainsRune(line, '–') {
			t.Errorf("line %d holds a long dash; the documentation uses none", n+1)
		}
	}
}

// exampleEnv is a machine for running the examples: any list file holds
// this machine's address, and the only name is localhost.
func exampleEnv() Env {
	return Env{
		Resolver:     fakeResolver{},
		SocketBudget: testBudget,
		Networks:     testNetworks,
		Stdin:        strings.NewReader(""),
		Open: func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("127.0.0.1\n")), nil
		},
	}
}

// plansNoScan reports whether a command line plans no scan of its own: it
// prints and exits, or it takes the targets of the scan from the file of
// an earlier one (--resume given without targets).
func plansNoScan(opts *Options) bool {
	continues := opts.Resume != "" && len(opts.Targets) == 0 && len(opts.TargetFiles) == 0 && !opts.LocalNetwork
	return opts.Help || opts.Version || opts.InterfaceList || continues
}

func TestEveryOptionHasAnExampleThatRunsAgainstThisMachineOnly(t *testing.T) {
	used := make(map[string]bool)
	for _, s := range allSpecs() {
		name := s.primary()
		used[name] = true
		example, ok := examples[name]
		if !ok {
			t.Errorf("option %s has no example", name)
			continue
		}
		opts, err := Parse(strings.Fields(example))
		if err != nil {
			t.Errorf("the example for %s does not parse: %v", name, err)
			continue
		}
		if !mentions(s, strings.Fields(example)) {
			t.Errorf("the example for %s (%q) does not use the option", name, example)
		}
		if plansNoScan(opts) {
			continue
		}
		plan, err := Build(context.Background(), opts, exampleEnv())
		if err != nil {
			t.Errorf("the example for %s cannot be planned: %v", name, err)
			continue
		}
		for _, target := range plan.Targets {
			if !target.Addr.IsLoopback() {
				t.Errorf("the example for %s names %s; examples name this machine only", name, target.Addr)
			}
		}
	}
	for name := range examples {
		if !used[name] {
			t.Errorf("there is an example for %q, which is not an option's first spelling", name)
		}
	}
}

// mentions reports whether an example's arguments use one of the option's
// spellings.
func mentions(s *spec, args []string) bool {
	for _, arg := range args {
		word := strings.TrimLeft(arg, "-")
		for _, name := range append(append([]string{}, s.long...), s.short...) {
			if strings.HasPrefix(word, name) {
				return true
			}
		}
	}
	return false
}

func TestOptionErrorsEndWithAnExample(t *testing.T) {
	if msg := usageError(t, "--rate"); !strings.Contains(msg, "For example: raadmap --rate 500 127.0.0.1") {
		t.Errorf("message = %q", msg)
	}
	if msg := usageError(t, "-T9"); !strings.Contains(msg, "For example: raadmap -T4 127.0.0.1") {
		t.Errorf("message = %q", msg)
	}
}

// insideAName matches an underscore between two letters or digits, as in
// the name of a variable of the environment. Markdown reads an underscore
// as markup only at the edge of a word, so one inside a name is text.
var insideAName = regexp.MustCompile(`([A-Za-z0-9])_([A-Za-z0-9])`)

func TestDescriptionsAreSafeInsideMarkdown(t *testing.T) {
	for _, s := range allSpecs() {
		if strings.ContainsAny(insideAName.ReplaceAllString(s.help, "$1$2"), "*_|<>`") {
			t.Errorf("%s: the description holds a character Markdown would read as markup: %q", s.primary(), s.help)
		}
	}
	for i := range refusals {
		if strings.ContainsAny(refusals[i].what+refusals[i].instead, "*_|<>`") {
			t.Errorf("refusal %d holds a character Markdown would read as markup", i)
		}
	}
}
