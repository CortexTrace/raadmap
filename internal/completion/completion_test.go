package completion

import (
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
)

// Copies of the completion scripts are kept in the repository, because the
// packages and the release archives carry them as files. The tests below
// fail when a copy is not what the option table gives today. Rewrite the
// copies with:
//
//	RAADMAP_UPDATE_PACKAGING=1 go test ./internal/manual ./internal/completion

// Where the kept copies are, and the variable that rewrites them.
const (
	keptFolder = "../../packaging/completions/"
	updateEnv  = "RAADMAP_UPDATE_PACKAGING"
)

// keptScripts returns the name of each kept file with what it must hold.
// The names are the ones each shell looks for.
func keptScripts(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{cli.ShortName + ".fish": FishShortName()}
	for shell, name := range map[string]string{
		Bash:       cli.ProgramName + ".bash",
		Zsh:        "_" + cli.ProgramName,
		Fish:       cli.ProgramName + ".fish",
		PowerShell: cli.ProgramName + ".ps1",
	} {
		script, err := Script(shell)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = script
	}
	return files
}

// TestTheKeptScriptsAreCurrent holds every copy in packaging/completions
// to the script the program prints.
func TestTheKeptScriptsAreCurrent(t *testing.T) {
	for name, fresh := range keptScripts(t) {
		path := keptFolder + name
		if os.Getenv(updateEnv) != "" {
			if err := os.WriteFile(path, []byte(fresh), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		kept, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(kept) != fresh {
			t.Errorf("%s is not the script the option table gives; rewrite it with %s=1 go test ./internal/completion", path, updateEnv)
		}
	}
}

// TestEveryScriptOffersEveryOption fails when an option of the table, by
// any of its spellings, is missing from a kept script.
func TestEveryScriptOffersEveryOption(t *testing.T) {
	options := cli.OptionList()
	if len(options) == 0 {
		t.Fatal("the option table is empty, so nothing was checked")
	}
	for name := range keptScripts(t) {
		if name == cli.ShortName+".fish" {
			// One line that borrows the completions of the full name.
			continue
		}
		kept, err := os.ReadFile(keptFolder + name)
		if err != nil {
			t.Fatal(err)
		}
		for _, option := range options {
			for _, short := range option.Short {
				if !offers(string(kept), name, "-", short) {
					t.Errorf("%s does not offer -%s", name, short)
				}
			}
			for _, long := range option.Long {
				if !offers(string(kept), name, "--", long) {
					t.Errorf("%s does not offer --%s", name, long)
				}
			}
		}
	}
}

// offers reports whether a script offers an option. Fish names an option
// by a flag of its own (-s p, -o sV, -l ports); the other shells hold the
// spelling as it is typed, as a whole word.
func offers(script, file, dashes, name string) bool {
	if strings.HasSuffix(file, ".fish") {
		flag := " -l "
		switch {
		case dashes == "-" && len(name) == 1:
			flag = " -s "
		case dashes == "-":
			flag = " -o "
		}
		return regexp.MustCompile(regexp.QuoteMeta(flag+name) + `( |$)`).MatchString(script)
	}
	whole := regexp.MustCompile(`(^|[ '"|(])` + regexp.QuoteMeta(dashes+name) + `($|[ '":|)])`)
	for line := range strings.Lines(script) {
		if whole.MatchString(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

// TestOffersTellsAWholeWordFromPartOfOne holds the check itself.
func TestOffersTellsAWholeWordFromPartOfOne(t *testing.T) {
	if offers(`compgen -W "--ports-list"`, "x.bash", "--", "ports") {
		t.Error("--ports was found inside --ports-list")
	}
	if !offers(`compgen -W "-p --ports"`, "x.bash", "--", "ports") {
		t.Error("--ports was not found as a word")
	}
	if !offers("complete -c raadmap -s p -l ports -x", "x.fish", "-", "p") || offers("complete -c x -l ports-list", "x.fish", "--", "ports") {
		t.Error("the fish flags are not read as whole words")
	}
}

// TestEveryKindOfValueIsPresent guards the scripts' case statements, each
// of which lists the options of one kind: an empty list would leave an
// empty pattern, which a shell refuses.
func TestEveryKindOfValueIsPresent(t *testing.T) {
	for kind, name := range map[int]string{fileValue: "a file", dirValue: "a directory", otherValue: "another value", noValue: "no value"} {
		if len(wordsOf(kind)) == 0 {
			t.Errorf("no option takes %s; the scripts' case statements assume at least one does", name)
		}
	}
}

// TestAnUnknownShellIsRefusedByName checks the error for a shell there is
// no script for.
func TestAnUnknownShellIsRefusedByName(t *testing.T) {
	_, err := Script("tcsh")
	if err == nil || !strings.Contains(err.Error(), "tcsh") || !strings.Contains(err.Error(), Fish) {
		t.Errorf("Script(tcsh) gave %v, want an error naming the shell and the shells there are", err)
	}
}

// TestFirstSentence holds the cut of a description to what fits beside a
// completion.
func TestFirstSentence(t *testing.T) {
	for text, want := range map[string]string{
		"Scan these ports. The default is the 1000 most common.": "Scan these ports",
		"Print the version.": "Print the version",
		"No full stop":       "No full stop",
	} {
		if got := firstSentence(text); got != want {
			t.Errorf("firstSentence(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestEveryScriptOffersTheWordsOfAChoice checks that each shell offers the
// fixed words of an option whose value is one of a few, such as --color:
// bash and zsh in the arm for the option's spellings, fish beside the
// option and PowerShell in its table of choices.
func TestEveryScriptOffersTheWordsOfAChoice(t *testing.T) {
	all := choices()
	if len(all) == 0 {
		t.Fatal("no option has a fixed set of values, so nothing was checked")
	}
	for _, c := range all {
		words := strings.Join(c.values, " ")
		arm := strings.Join(c.spellings, "|") + ")"
		scripts := map[string]string{Bash: bashScript(), Zsh: zshScript(), Fish: fishScript(), PowerShell: powerShellScript()}
		for shell, want := range map[string][]string{
			Bash:       {arm, `compgen -W "` + words + `"`},
			Zsh:        {arm, "compadd -- " + words},
			Fish:       {"-x -a '" + words + "'"},
			PowerShell: {"$choices[" + powerShellQuoted(c.spellings[0]) + "] = @(" + powerShellList(c.values) + ")"},
		} {
			for _, piece := range want {
				if !strings.Contains(scripts[shell], piece) {
					t.Errorf("the %s script does not offer the values of %s: %q is missing", shell, c.spellings[0], piece)
				}
			}
		}
	}
	if got := choices()[0]; !slices.Equal(got.values, []string{"auto", "always", "never"}) || !slices.Contains(got.spellings, "--color") {
		t.Errorf("the first option with fixed values is %v, want --color with auto, always and never", got)
	}
}

// TestTheColourOptionIsOfferedUnderEverySpelling checks that the values of
// the colour option are offered after each of its four spellings, one dash
// or two and either spelling of the word, as the parser reads them all, and
// after the option given to the vuln and vendor commands too: bash and zsh
// in an arm of the commands' own, fish by the word before the cursor and
// PowerShell in a list the commands' branch reads.
func TestTheColourOptionIsOfferedUnderEverySpelling(t *testing.T) {
	c := commandChoice()
	for _, spelling := range []string{"-color", "--color", "-colour", "--colour"} {
		if !slices.Contains(c.spellings, spelling) {
			t.Errorf("the colour option is not offered after %s: its spellings are %v", spelling, c.spellings)
		}
	}
	words := strings.Join(c.values, " ")
	arm := strings.Join(c.spellings, "|") + ")"
	for shell, want := range map[string][]string{
		Bash:       {"                    " + arm + "\n                        COMPREPLY=( $(compgen -W \"" + words + "\""},
		Zsh:        {"                    " + arm + "\n                        compadd -- " + words},
		Fish:       {"-n 'contains -- (commandline -opc)[-1] -color -colour' -x -a '" + words + "'"},
		PowerShell: {"$commandChoices = @(" + powerShellList(c.spellings) + ")", "$typed[$position - 1] -cin $commandChoices"},
	} {
		script, err := Script(shell)
		if err != nil {
			t.Fatal(err)
		}
		for _, piece := range want {
			if !strings.Contains(script, piece) {
				t.Errorf("the %s script lacks %q", shell, piece)
			}
		}
	}
}

// TestPowerShellReadsTheChoicesByExactSpelling checks that the table of
// choices in the PowerShell script tells spellings that differ in case
// alone apart: a hashtable of PowerShell ignores case unless it is made
// with a comparer that does not.
func TestPowerShellReadsTheChoicesByExactSpelling(t *testing.T) {
	script := powerShellScript()
	if !strings.Contains(script, "$choices = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)") {
		t.Error("the table of choices is not made with an ordinal comparer, so it ignores case")
	}
	if strings.Contains(script, "$choices = @{") {
		t.Error("the table of choices is a hashtable literal, which ignores case")
	}
}

// TestBashOffersTheColourValuesToEveryCommand runs the bash script in bash,
// when there is one, with the line typed so far as bash hands it over, and
// reads what it offers: the colour values after each spelling of the
// option, for the scan and for the vuln and vendor commands, and the words
// of a command after its name.
func TestBashOffersTheColourValuesToEveryCommand(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash on this machine")
	}
	for _, c := range []struct {
		words []string
		want  string
	}{
		{[]string{"raadmap", "-color", ""}, "auto always never"},
		{[]string{"raadmap", "--colour", "a"}, "auto always"},
		{[]string{"raadmap", "vuln", "-color", ""}, "auto always never"},
		{[]string{"raadmap", "vendor", "status", "--color", "n"}, "never"},
		{[]string{"raadmap", "vuln", ""}, "update status lookup"},
		{[]string{"raadmap", "vendor", "status", ""}, ""},
	} {
		line := "source /dev/stdin <<<\"$1\"; shift; COMP_WORDS=(\"$@\"); COMP_CWORD=$(( $# - 1 )); _raadmap 2>/dev/null; echo \"${COMPREPLY[*]}\""
		out, err := exec.Command(bash, append([]string{"-c", line, "bash", bashScript()}, c.words...)...).Output()
		if err != nil {
			t.Fatalf("%q: %v", c.words, err)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("after %q bash offers %q, want %q", c.words, got, c.want)
		}
	}
}
