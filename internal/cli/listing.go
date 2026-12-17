package cli

// This file gives the option table to the programs that write about the
// command line without reading it: the manual page (internal/manual) and
// the shell completions (internal/completion). They are handed a copy of
// what the table says, in the order of the help text, so that a page or a
// completion can never describe an option the parser does not have.

import "slices"

// OptionInfo is one option as a reader of the manual or a shell needs it.
type OptionInfo struct {
	// Short are the letter forms without their dash ("p", "sV"), and Long
	// the names without their dashes ("ports"). Either may be empty.
	Short []string
	Long  []string
	// Arg names the value the option takes ("FILE", "PORTS"); it is empty
	// for an option that takes none.
	Arg string
	// JoinedOnly reports that a value is read only when it is joined to the
	// letter form (-PS22,80), never from the next argument.
	JoinedOnly bool
	// Topic is the heading the help text files the option under.
	Topic string
	// Help says what the option does, and Default states its default when
	// the help text states one.
	Help    string
	Default string
	// Example is one command line that uses the option, program name
	// included.
	Example string
	// Values are the only words the option's value may be, when it is one
	// of a fixed few, such as "auto", "always" and "never"; nil when the
	// value is a number, a list, a name or a file.
	Values []string
}

// OptionList returns every option RaadMap accepts, grouped by topic in the
// order the help text prints them.
func OptionList() []OptionInfo {
	var list []OptionInfo
	for t := topicTargets; t <= topicOther; t++ {
		for _, s := range allSpecs() {
			if s.topic != t {
				continue
			}
			info := OptionInfo{
				Short: append([]string(nil), s.short...), Long: append([]string(nil), s.long...),
				JoinedOnly: s.kind == joined,
				Topic:      topicTitles[t], Help: s.help, Default: s.def, Example: exampleOf(s),
				Values: slices.Clone(s.values),
			}
			if s.kind == value || s.kind == joined {
				info.Arg = s.arg
			}
			list = append(list, info)
		}
	}
	return list
}

// Spellings returns every way to type the option as the help text shows it,
// letter forms first: "-p PORTS", "--ports PORTS".
func (o OptionInfo) Spellings() []string {
	k := flag
	switch {
	case o.JoinedOnly:
		k = joined
	case o.Arg != "":
		k = value
	}
	return spellings(o.Short, o.Long, k, o.Arg)
}

// TopicNames returns the headings of the help text, in the order they are
// printed.
func TopicNames() []string {
	names := make([]string, 0, len(topicTitles))
	for t := topicTargets; t <= topicOther; t++ {
		names = append(names, topicTitles[t])
	}
	return names
}

// The two names the program is installed under.
const (
	// ProgramName is the name the program is run by.
	ProgramName = programName
	// ShortName is the second, shorter name the packages install beside
	// it: a link to the same program, for people who type it often. It was
	// chosen because no other program or package was found to use it
	// (docs/PACKAGING.md records the search).
	ShortName = "raad"
)
