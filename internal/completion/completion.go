// Package completion writes the scripts that let a shell complete RaadMap's
// command line when the Tab key is pressed: one each for bash, zsh, fish
// and PowerShell. Every script is generated from the option table the
// parser reads (cli.OptionList), so a shell never offers an option the
// program does not have. Copies are kept in packaging/completions, and a
// test fails when a copy is out of date.
//
// Each script completes both names the program is installed under
// (cli.ProgramName and cli.ShortName).
package completion

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/colour"
)

// The shells a script can be written for.
const (
	Bash       = "bash"
	Zsh        = "zsh"
	Fish       = "fish"
	PowerShell = "powershell"
)

// Shells lists the shells a script can be written for.
func Shells() []string {
	return []string{Bash, Zsh, Fish, PowerShell}
}

// Command is a first word of the command line that is a command of its
// own, with the words that may follow it.
type Command struct {
	// Name is the first word, and Does says what its commands are for.
	Name, Does string
	// Sub are the words that may follow it.
	Sub []string
}

// Commands returns the commands a script offers as the first word.
func Commands() []Command {
	kept := []string{"update", "status", "lookup"}
	return []Command{
		{Name: "vuln", Does: "Keep and query the local vulnerability index", Sub: kept},
		{Name: "vendor", Does: "Keep and query the local registry of hardware address makers", Sub: kept},
	}
}

// The kinds of value an option takes, as far as a shell can help with one.
const (
	// noValue is an option that takes no value from the next word.
	noValue = iota
	// fileValue is a value that names a file.
	fileValue
	// dirValue is a value that names a directory.
	dirValue
	// otherValue is a value a shell cannot guess: a number, a list of
	// ports, a time.
	otherValue
	// choiceValue is a value that is one of a fixed few words, which the
	// shell offers (cli.OptionInfo.Values).
	choiceValue
)

// fileArgs and dirArgs are the names the option table gives a value that
// is a file or a directory.
var (
	fileArgs = []string{"FILE", "BASE"}
	dirArgs  = []string{"DIR"}
)

// valueKind says what kind of value follows an option as the next word.
func valueKind(option cli.OptionInfo) int {
	switch {
	case option.Arg == "" || option.JoinedOnly:
		return noValue
	case len(option.Values) > 0:
		return choiceValue
	case slices.Contains(fileArgs, option.Arg):
		return fileValue
	case slices.Contains(dirArgs, option.Arg):
		return dirValue
	default:
		return otherValue
	}
}

// word is one spelling of an option as it is typed, with its dashes.
type word struct {
	// text is the spelling: "-p", "--ports".
	text string
	// tip is a short description of the option.
	tip string
	// kind is the kind of value that follows (noValue, fileValue, ...).
	kind int
}

// words returns every spelling of every option, in the order of the help
// text, letter forms before names.
func words() []word {
	var all []word
	for _, option := range cli.OptionList() {
		tip, kind := firstSentence(option.Help), valueKind(option)
		for _, name := range option.Short {
			all = append(all, word{"-" + name, tip, kind})
		}
		for _, name := range option.Long {
			all = append(all, word{"--" + name, tip, kind})
		}
	}
	return all
}

// firstSentence returns the first sentence of a description without its
// full stop, which is what fits beside a completion.
func firstSentence(text string) string {
	if before, _, found := strings.Cut(text, ". "); found {
		return before
	}
	return strings.TrimSuffix(text, ".")
}

// wordsOf returns the spellings whose value is of one of the given kinds.
func wordsOf(kinds ...int) []string {
	var texts []string
	for _, w := range words() {
		if slices.Contains(kinds, w.kind) {
			texts = append(texts, w.text)
		}
	}
	return texts
}

// choice is an option whose value is one of a fixed few words: its
// spellings and those words.
type choice struct {
	spellings, values []string
}

// choices returns the options whose value is one of a fixed few words, in
// the order of the help text. A name is spelt with one dash and with two,
// as the parser reads it either way (for example -color and --color).
func choices() []choice {
	var all []choice
	for _, option := range cli.OptionList() {
		if valueKind(option) != choiceValue {
			continue
		}
		var spellings []string
		for _, name := range option.Short {
			spellings = append(spellings, "-"+name)
		}
		for _, name := range option.Long {
			spellings = append(spellings, "-"+name, "--"+name)
		}
		all = append(all, choice{spellings: spellings, values: option.Values})
	}
	return all
}

// commandChoice returns the one option with a fixed few words that the
// commands of their own (Commands) take as well: the colour option, which
// every command declares (terminal.Colours.AddFlags). Its spellings come
// from the scan's option table and its names from colour.OptionNames.
func commandChoice() choice {
	for _, c := range choices() {
		if slices.Contains(c.spellings, "--"+colour.OptionNames[0]) {
			return c
		}
	}
	return choice{}
}

// singleDashNames returns the spellings of a choice that are a name behind
// one dash, which fish does not read as the option's long name.
func singleDashNames(c choice) []string {
	var names []string
	for _, spelling := range c.spellings {
		if !strings.HasPrefix(spelling, "--") && len(spelling) > len("-x") {
			names = append(names, spelling)
		}
	}
	return names
}

// commandNames returns the first words that are commands of their own.
func commandNames() []string {
	var names []string
	for _, command := range Commands() {
		names = append(names, command.Name)
	}
	return names
}

// header is the comment every script opens with. All four shells begin a
// comment with the same character.
func header(shell string) string {
	return fmt.Sprintf("# %s completion for %s and %s.\n"+
		"# Generated from RaadMap's option table by \"%s completion %s\". Do not edit by hand.\n",
		shell, cli.ProgramName, cli.ShortName, cli.ProgramName, shell)
}

// Script returns the completion script for a shell, or an error that names
// the shells there is one for.
func Script(shell string) (string, error) {
	switch shell {
	case Bash:
		return bashScript(), nil
	case Zsh:
		return zshScript(), nil
	case Fish:
		return fishScript(), nil
	case PowerShell:
		return powerShellScript(), nil
	}
	return "", fmt.Errorf("there is no completion script for %q; the shells are %s", shell, strings.Join(Shells(), ", "))
}

// allTexts returns every spelling of every option.
func allTexts() []string {
	return wordsOf(noValue, fileValue, dirValue, otherValue, choiceValue)
}

// bashScript returns the script for bash. It needs nothing but bash
// itself: no helper package has to be installed.
func bashScript() string {
	var b strings.Builder
	b.WriteString(header(Bash))
	fmt.Fprintf(&b, `_%[1]s() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    COMPREPLY=()

    # A command of its own: the value of its colour option, or the word
    # after it, and nothing more.
    if [ "$COMP_CWORD" -ge 2 ]; then
        case "${COMP_WORDS[1]}" in
            %[2]s)
                case "$prev" in
                    %[11]s)
                        COMPREPLY=( $(compgen -W "%[12]s" -- "$cur") )
                        return ;;
                esac
                if [ "$COMP_CWORD" -eq 2 ]; then
                    COMPREPLY=( $(compgen -W "%[3]s" -- "$cur") )
                fi
                return ;;
        esac
    fi

    # The value of the option before the cursor.
    case "$prev" in
%[10]s        %[4]s)
            compopt -o filenames 2>/dev/null
            COMPREPLY=( $(compgen -f -- "$cur") )
            return ;;
        %[5]s)
            compopt -o filenames 2>/dev/null
            COMPREPLY=( $(compgen -d -- "$cur") )
            return ;;
        %[6]s)
            # A number, a list or a time: nothing a shell can suggest.
            return ;;
    esac

    case "$cur" in
        -*)
            COMPREPLY=( $(compgen -W "%[7]s" -- "$cur") ) ;;
        *)
            if [ "$COMP_CWORD" -eq 1 ]; then
                COMPREPLY=( $(compgen -W "%[8]s" -- "$cur") )
            fi ;;
    esac
}
complete -F _%[1]s %[1]s %[9]s
`,
		cli.ProgramName,
		strings.Join(commandNames(), "|"),
		strings.Join(Commands()[0].Sub, " "),
		strings.Join(wordsOf(fileValue), "|"),
		strings.Join(wordsOf(dirValue), "|"),
		strings.Join(wordsOf(otherValue), "|"),
		strings.Join(allTexts(), " "),
		strings.Join(commandNames(), " "),
		cli.ShortName,
		bashChoices(),
		strings.Join(commandChoice().spellings, "|"),
		strings.Join(commandChoice().values, " "))
	return b.String()
}

// bashChoices returns the arms of the bash script that offer the words an
// option's value may be.
func bashChoices() string {
	var b strings.Builder
	for _, c := range choices() {
		fmt.Fprintf(&b, "        %s)\n            COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") )\n            return ;;\n",
			strings.Join(c.spellings, "|"), strings.Join(c.values, " "))
	}
	return b.String()
}

// singleQuoted writes text as a single-quoted string of a POSIX shell, zsh
// or fish: a quote inside it closes the string, is written escaped, and
// opens the string again.
func singleQuoted(text string) string {
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

// zshScript returns the script for zsh's completion system.
func zshScript() string {
	var b strings.Builder
	fmt.Fprintf(&b, "#compdef %s %s\n", cli.ProgramName, cli.ShortName)
	b.WriteString(header(Zsh))
	fmt.Fprintf(&b, "_%s() {\n    local -a options commands kept\n", cli.ProgramName)

	b.WriteString("    commands=(\n")
	for _, command := range Commands() {
		fmt.Fprintf(&b, "        %s\n", singleQuoted(command.Name+":"+command.Does))
	}
	b.WriteString("    )\n")
	fmt.Fprintf(&b, "    kept=(%s)\n", strings.Join(Commands()[0].Sub, " "))

	b.WriteString("    options=(\n")
	for _, w := range words() {
		// A colon parts a completion from its description, so one inside
		// either is written escaped.
		fmt.Fprintf(&b, "        %s\n", singleQuoted(w.text+":"+strings.ReplaceAll(w.tip, ":", `\:`)))
	}
	b.WriteString("    )\n")

	fmt.Fprintf(&b, `
    # A command of its own: the value of its colour option, or the word
    # after it, and nothing more.
    if (( CURRENT > 2 )); then
        case $words[2] in
            %[1]s)
                case $words[CURRENT-1] in
                    %[7]s)
                        compadd -- %[8]s
                        return ;;
                esac
                (( CURRENT == 3 )) && _describe -t commands 'command' kept
                return ;;
        esac
    fi

    # The value of the option before the cursor.
    case $words[CURRENT-1] in
%[6]s        %[2]s)
            _files
            return ;;
        %[3]s)
            _files -/
            return ;;
        %[4]s)
            _message 'value'
            return ;;
    esac

    if [[ $words[CURRENT] == -* ]]; then
        _describe -t options 'option' options
    elif (( CURRENT == 2 )); then
        _describe -t commands 'command' commands
    fi
}
_%[5]s "$@"
`,
		strings.Join(commandNames(), "|"),
		strings.Join(wordsOf(fileValue), "|"),
		strings.Join(wordsOf(dirValue), "|"),
		strings.Join(wordsOf(otherValue), "|"),
		cli.ProgramName,
		zshChoices(),
		strings.Join(commandChoice().spellings, "|"),
		strings.Join(commandChoice().values, " "))
	return b.String()
}

// zshChoices returns the arms of the zsh script that offer the words an
// option's value may be.
func zshChoices() string {
	var b strings.Builder
	for _, c := range choices() {
		fmt.Fprintf(&b, "        %s)\n            compadd -- %s\n            return ;;\n",
			strings.Join(c.spellings, "|"), strings.Join(c.values, " "))
	}
	return b.String()
}

// fishScript returns the script for fish. Fish reads the script for a
// command from a file named after it, so the short name has a file of its
// own (FishShortName).
func fishScript() string {
	var b strings.Builder
	b.WriteString(header(Fish))
	name := cli.ProgramName
	// Targets are hosts, not files, so files are offered only where an
	// option asks for one.
	fmt.Fprintf(&b, "complete -c %s -f\n", name)
	for _, command := range Commands() {
		fmt.Fprintf(&b, "complete -c %s -n __fish_use_subcommand -a %s -d %s\n", name, command.Name, singleQuoted(command.Does))
		fmt.Fprintf(&b, "complete -c %s -n '__fish_seen_subcommand_from %s' -a %s\n", name, command.Name, singleQuoted(strings.Join(command.Sub, " ")))
	}
	for _, option := range cli.OptionList() {
		fmt.Fprintf(&b, "complete -c %s", name)
		for _, short := range option.Short {
			// Fish tells a single letter (-p) from a word behind one dash
			// (-sV).
			if len(short) == 1 {
				fmt.Fprintf(&b, " -s %s", short)
			} else {
				fmt.Fprintf(&b, " -o %s", short)
			}
		}
		for _, long := range option.Long {
			fmt.Fprintf(&b, " -l %s", long)
		}
		switch valueKind(option) {
		case fileValue:
			b.WriteString(" -r -F")
		case dirValue:
			b.WriteString(" -x -a '(__fish_complete_directories)'")
		case otherValue:
			b.WriteString(" -x")
		case choiceValue:
			fmt.Fprintf(&b, " -x -a %s", singleQuoted(strings.Join(option.Values, " ")))
		}
		fmt.Fprintf(&b, " -d %s\n", singleQuoted(firstSentence(option.Help)))
	}
	// Fish reads -l color as --color only, so the value after a name
	// behind one dash (-color), for the scan and for the commands of their
	// own alike, is offered by the word before the cursor.
	for _, c := range choices() {
		if names := singleDashNames(c); len(names) > 0 {
			fmt.Fprintf(&b, "complete -c %s -n %s -x -a %s\n", name,
				singleQuoted("contains -- (commandline -opc)[-1] "+strings.Join(names, " ")), singleQuoted(strings.Join(c.values, " ")))
		}
	}
	return b.String()
}

// FishShortName returns the script fish reads for the short name: one line
// that gives it the completions of the full name.
func FishShortName() string {
	return header(Fish) + fmt.Sprintf("complete -c %s -w %s\n", cli.ShortName, cli.ProgramName)
}

// powerShellQuoted writes text as a single-quoted PowerShell string, in
// which a quote is written twice.
func powerShellQuoted(text string) string {
	return "'" + strings.ReplaceAll(text, "'", "''") + "'"
}

// powerShellList writes words as a PowerShell list of strings.
func powerShellList(texts []string) string {
	quoted := make([]string, len(texts))
	for i, text := range texts {
		quoted[i] = powerShellQuoted(text)
	}
	return strings.Join(quoted, ", ")
}

// powerShellScript returns the script for PowerShell, on Windows or any
// other system. It is loaded by running it, for example from the profile.
func powerShellScript() string {
	var b strings.Builder
	b.WriteString(header(PowerShell))
	fmt.Fprintf(&b, "Register-ArgumentCompleter -Native -CommandName %s -ScriptBlock {\n", powerShellList([]string{cli.ProgramName, cli.ShortName}))
	b.WriteString("    param($wordToComplete, $commandAst, $cursorPosition)\n\n")
	b.WriteString("    $options = @(\n")
	for _, w := range words() {
		fmt.Fprintf(&b, "        @{ Name = %s; Tip = %s }\n", powerShellQuoted(w.text), powerShellQuoted(w.tip))
	}
	b.WriteString("    )\n    $commands = @(\n")
	for _, command := range Commands() {
		fmt.Fprintf(&b, "        @{ Name = %s; Tip = %s }\n", powerShellQuoted(command.Name), powerShellQuoted(command.Does))
	}
	b.WriteString("    )\n")
	fmt.Fprintf(&b, "    $kept = @(%s)\n", powerShellList(Commands()[0].Sub))
	// A hashtable of PowerShell ignores case unless it is given a comparer
	// that does not, and two spellings of an option may differ in case
	// alone.
	b.WriteString("    $choices = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)\n")
	for _, c := range choices() {
		for _, spelling := range c.spellings {
			fmt.Fprintf(&b, "    $choices[%s] = @(%s)\n", powerShellQuoted(spelling), powerShellList(c.values))
		}
	}
	fmt.Fprintf(&b, "    $commandChoices = @(%s)\n", powerShellList(commandChoice().spellings))
	fmt.Fprintf(&b, `
    # The words typed so far, the program's name first. The word being
    # completed is the last of them unless it is still empty.
    $typed = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })
    $position = $typed.Count
    if ($wordToComplete -ne '') { $position = $typed.Count - 1 }

    if ($position -ge 2 -and $typed[1] -cin @(%s)) {
        # A command of its own: the value of its colour option, or the word
        # after it, and nothing more.
        $offered = @()
        if ($position -ge 3 -and $typed[$position - 1] -cin $commandChoices) {
            $offered = $choices[$typed[$position - 1]] | ForEach-Object { @{ Name = $_; Tip = $_ } }
        } elseif ($position -eq 2) {
            $offered = $kept | ForEach-Object { @{ Name = $_; Tip = $_ } }
        }
    } elseif ($position -ge 2 -and $choices.ContainsKey($typed[$position - 1])) {
        # The value of an option that is one of a fixed few words.
        $offered = $choices[$typed[$position - 1]] | ForEach-Object { @{ Name = $_; Tip = $_ } }
    } elseif ($wordToComplete -like '-*') {
        $offered = $options
    } elseif ($position -eq 1) {
        $offered = $commands
    } else {
        $offered = @()
    }

    $offered | Where-Object { $_.Name -clike "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Tip)
    }
}
`, powerShellList(commandNames()))
	return b.String()
}
