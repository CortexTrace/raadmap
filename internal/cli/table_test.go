package cli

import (
	"errors"
	"strings"
	"testing"
	"unicode"
)

// sampleValues gives a value each option that takes one accepts, by the
// name of its argument in the help text.
var sampleValues = map[string]string{
	"LIST": "127.0.0.1", "FILE": "list.txt", "N": "7", "PORTS": "80", "TIME": "1s", "WHEN": "never",
	"0-5": "3", "0-9": "5", "DEPTH": "light", "TEXT": "example", "DIR": "db", "BASE": "scan", "NAME": "lo0", "ADDRESS": "raadmap.xsl",
}

// typedForms returns every way to type an option on the command line.
func typedForms(s *spec) [][]string {
	var forms [][]string
	withValue := func(name string) []string {
		if s.kind == value {
			return []string{name, sampleValues[s.arg]}
		}
		return []string{name}
	}
	for _, name := range s.short {
		forms = append(forms, withValue("-"+name))
	}
	for _, name := range s.long {
		forms = append(forms, withValue("-"+name), withValue("--"+name))
	}
	return forms
}

func TestEveryAcceptedSpellingIsReachable(t *testing.T) {
	for _, s := range allSpecs() {
		if len(s.short)+len(s.long) == 0 {
			t.Errorf("an option has no spelling: %q", s.help)
		}
		if s.kind == value && sampleValues[s.arg] == "" {
			t.Errorf("no sample value for argument %q", s.arg)
		}
		for _, form := range typedForms(s) {
			if _, err := Parse(form); err != nil {
				t.Errorf("Parse(%q): %v", form, err)
			}
		}
	}
}

func TestShortSpellingsFitTheParser(t *testing.T) {
	families := "sPoi"
	for _, s := range allSpecs() {
		for _, name := range s.short {
			inFamily := strings.ContainsRune(families, rune(name[0]))
			switch {
			case inFamily && len(name) > 2:
				t.Errorf("-%s: a family option is its family letter and one more", name)
			case !inFamily && len(name) != 1:
				t.Errorf("-%s: an option outside the letter families is one letter", name)
			case s.kind == joined && !inFamily:
				t.Errorf("-%s: only a family option may take a joined-only value", name)
			}
		}
	}
}

func TestEveryOptionIsDescribed(t *testing.T) {
	for _, s := range allSpecs() {
		name := append(append([]string{}, s.long...), s.short...)[0]
		switch {
		case !strings.HasSuffix(s.help, "."):
			t.Errorf("%s: the description must be a sentence", name)
		case s.kind == value && s.arg == "":
			t.Errorf("%s: an option that takes a value must name it", name)
		case s.apply == nil:
			t.Errorf("%s: nothing stores the option", name)
		}
		if _, known := topicTitles[s.topic]; !known {
			t.Errorf("%s: unknown help topic", name)
		}
	}
}

// refusalPhrases are the words each kind of refusal must use, so a person
// can tell "not yet" from "never".
var refusalPhrases = map[refusalClass]string{
	planned: "not implemented yet",
	absent:  "not available",
	hiding:  "out of scope",
}

func TestEveryRefusedSpellingIsRefusedWithItsReason(t *testing.T) {
	for i := range refusals {
		r := &refusals[i]
		if r.what == "" || len(r.short)+len(r.long) == 0 {
			t.Errorf("refusal %d is incomplete: %+v", i, r)
		}
		var typed []string
		for _, name := range r.short {
			typed = append(typed, "-"+name)
		}
		for _, name := range r.long {
			typed = append(typed, "-"+name, "--"+name)
		}
		for _, arg := range typed {
			_, err := Parse([]string{arg, "x", "127.0.0.1"})
			var refused *RefusedError
			if !errors.As(err, &refused) {
				t.Errorf("%s gave %v, want a refusal", arg, err)
				continue
			}
			if !strings.Contains(refused.Msg, refusalPhrases[r.class]) || !strings.Contains(refused.Msg, arg) {
				t.Errorf("%s was refused with %q, want its spelling and %q", arg, refused.Msg, refusalPhrases[r.class])
			}
		}
	}
}

func TestTheNamedGapsSayNotImplementedYet(t *testing.T) {
	for _, arg := range []string{"-O", "-sC", "--script"} {
		_, err := Parse([]string{arg})
		if err == nil || !strings.Contains(err.Error(), "not implemented yet") {
			t.Errorf("%s gave %v, want a refusal that says it is not implemented yet", arg, err)
		}
	}
	for _, arg := range []string{"-D", "-S", "-f", "--spoof-mac", "--data-length", "-g"} {
		_, err := Parse([]string{arg})
		if err == nil || !strings.Contains(err.Error(), "out of scope") || !strings.Contains(err.Error(), "hide") {
			t.Errorf("%s gave %v, want a refusal that says hiding a scan is out of scope", arg, err)
		}
	}
	if _, err := Parse([]string{"-sVC"}); err == nil {
		t.Error("a refused scan type after an accepted one must still be refused")
	}
	if _, err := Parse([]string{"-sUZ"}); err == nil {
		t.Error("a refused scan type after the UDP scan must still be refused")
	}
}

func TestHelpCoversTheWholeTable(t *testing.T) {
	help := Help("9.9.9")
	if !strings.Contains(help, "RaadMap 9.9.9") {
		t.Error("the help does not state the version")
	}
	for _, s := range allSpecs() {
		for _, name := range s.short {
			if !strings.Contains(help, "-"+name) {
				t.Errorf("the help lacks -%s", name)
			}
		}
		for _, name := range s.long {
			if !strings.Contains(help, "--"+name) {
				t.Errorf("the help lacks --%s", name)
			}
		}
	}
	for i := range refusals {
		for _, name := range refusals[i].long {
			if !strings.Contains(help, "--"+name) {
				t.Errorf("the help does not say --%s is refused", name)
			}
		}
		for _, name := range refusals[i].short {
			if !strings.Contains(help, "-"+name) {
				t.Errorf("the help does not say -%s is refused", name)
			}
		}
	}
	for _, heading := range []string{"TARGETS", "PORTS", "HOST DISCOVERY", "TIMING AND SPEED", "OUTPUT", "NOT OFFERED", "EXAMPLES"} {
		if !strings.Contains(help, "\n"+heading+"\n") {
			t.Errorf("the help lacks the heading %s", heading)
		}
	}
}

func TestHelpIsPlainAndFitsTheScreen(t *testing.T) {
	for n, line := range strings.Split(Help("1.0"), "\n") {
		if len(line) > helpWidth {
			t.Errorf("line %d is %d characters wide, more than %d: %q", n+1, len(line), helpWidth, line)
		}
		for _, r := range line {
			if r > unicode.MaxASCII || (unicode.IsControl(r)) {
				t.Errorf("line %d holds %q; the help is plain ASCII", n+1, r)
			}
		}
	}
}

func TestBuildTableRefusesASpellingUsedTwice(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a spelling defined twice must be caught when the table is built")
		}
	}()
	twice := []*spec{{long: []string{"same"}}, {long: []string{"same"}}}
	buildTable(twice, nil)
}

func TestTemplatesAreOrderedFromSlowestToFastest(t *testing.T) {
	all := Templates()
	if len(all) != 6 || all[DefaultTemplate].Name != "normal" {
		t.Fatalf("templates = %+v", all)
	}
	for i, tpl := range all {
		if tpl.Number != i {
			t.Errorf("template at index %d has number %d", i, tpl.Number)
		}
		if i == 0 {
			continue
		}
		prev := all[i-1]
		if tpl.Rate <= prev.Rate || tpl.ConnectTimeout > prev.ConnectTimeout || tpl.MaxRetries > prev.MaxRetries || tpl.PortBudget > prev.PortBudget {
			t.Errorf("template %d is not faster than template %d in every column: %+v after %+v", i, i-1, tpl, prev)
		}
	}
	for _, name := range []string{"0", "crawl", "paranoid", "5", "sprint", "INSANE"} {
		if _, err := parseTiming(name); err != nil {
			t.Errorf("parseTiming(%q): %v", name, err)
		}
	}
}
