package cli

import (
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
)

// Letters that start a family of two-letter options. After "s" every
// further letter names another member (-sTV is -sT and -sV); after "P", "o"
// and "i" comes one member and, joined or in the next argument, its value.
const (
	familyScan      = 's'
	familyDiscovery = 'P'
	familyOutput    = 'o'
	familyInput     = 'i'
)

// pairLength is the length of a two-letter option such as "Pn" or "oX":
// the family letter and the letter that names the member.
const pairLength = 2

// endOfOptions is the argument after which everything is a target.
const endOfOptions = "--"

// bareDash is the value that stands for standard input or output, or for
// "every port" after -p.
const bareDash = "-"

// parser walks the arguments.
type parser struct {
	args []string
	// next is the index of the argument to read next.
	next int
	opts *Options
}

// Parse reads the command line (without the program name) into Options. It
// only reads: no file is opened and no name resolved until Build.
func Parse(args []string) (*Options, error) {
	p := &parser{args: args, opts: newOptions()}
	for p.next < len(p.args) {
		start, resumed := p.next, p.opts.Resume != ""
		arg := p.args[p.next]
		p.next++
		switch {
		case arg == endOfOptions:
			p.opts.Targets = append(p.opts.Targets, p.args[p.next:]...)
			p.opts.Rest = append(p.opts.Rest, p.args[start:]...)
			return p.opts, nil
		case arg == bareDash:
			return nil, usagef("a bare \"-\" is only meaningful as the value of an option, for example -p- or -oX -")
		case strings.HasPrefix(arg, "--"):
			if err := p.long(arg, arg[2:], true); err != nil {
				return nil, err
			}
		case strings.HasPrefix(arg, "-"):
			if err := p.single(arg); err != nil {
				return nil, err
			}
		default:
			p.opts.Targets = append(p.opts.Targets, arg)
		}
		if resumed == (p.opts.Resume != "") {
			// Every argument but --resume and its file is kept, so that a
			// run which continues an earlier scan can tell whether it was
			// given a command line of its own.
			p.opts.Rest = append(p.opts.Rest, p.args[start:p.next]...)
		}
	}
	return p.opts, nil
}

// single reads an argument that starts with one dash. A whole-word match on
// a long name wins, which keeps RaadMap's own flags (-ports, -rate)
// working; otherwise the argument is read as letters.
func (p *parser) single(arg string) error {
	word := arg[1:]
	name, _, _ := strings.Cut(word, "=")
	if lookup.long[name] != nil || lookup.refuseLong[name] != nil {
		return p.long(arg, word, false)
	}
	switch word[0] {
	case familyScan:
		return p.scanFamily(arg, word)
	case familyDiscovery, familyInput, familyOutput:
		return p.pairFamily(arg, word)
	default:
		return p.letters(arg, word)
	}
}

// long reads a long option: name, name=value, or name followed by its
// value in the next argument. strict says the argument began with two
// dashes, so an unknown name cannot be a run of letters.
func (p *parser) long(arg, word string, strict bool) error {
	name, joinedValue, hasValue := strings.Cut(word, "=")
	if r := lookup.refuseLong[name]; r != nil {
		return r.refuse(dashes(strict) + name)
	}
	s := lookup.long[name]
	if s == nil {
		return unknownLong(name)
	}
	typed := dashes(strict) + name
	if s.kind == value && !hasValue {
		var err error
		if joinedValue, err = p.take(typed, s); err != nil {
			return err
		}
	}
	return p.apply(s, typed, joinedValue)
}

// dashes returns the prefix an option was typed with.
func dashes(double bool) string {
	if double {
		return "--"
	}
	return "-"
}

// scanFamily reads -s followed by one or more scan-type letters.
func (p *parser) scanFamily(arg, word string) error {
	if len(word) == 1 {
		return usagef("%s needs a letter after it, for example -sV; see -h", arg)
	}
	for _, letter := range word[1:] {
		key := string(familyScan) + string(letter)
		typed := "-" + key
		if r := lookup.refuseShort[key]; r != nil {
			return r.refuse(typed)
		}
		s := lookup.short[key]
		if s == nil {
			return usagef("unknown scan type %s in %s; see -h for every option", output.Echo(typed), output.Echo(arg))
		}
		if err := p.apply(s, typed, ""); err != nil {
			return err
		}
	}
	return nil
}

// pairFamily reads a two-letter option of the P, o or i family and its
// value. A lone -o is RaadMap's own flag for a JSON lines file.
func (p *parser) pairFamily(arg, word string) error {
	key, rest := word, ""
	if len(word) > 1 {
		key, rest = word[:pairLength], word[pairLength:]
	}
	typed := "-" + key
	if r := lookup.refuseShort[key]; r != nil {
		return r.refuse(typed)
	}
	s := lookup.short[key]
	if s == nil {
		return unknownLetter(typed, arg)
	}
	switch s.kind {
	case flag, count:
		if rest != "" {
			return usagef("%s takes no value, but %s gives it %s", typed, output.Echo(arg), output.EchoQuoted(rest))
		}
	case value:
		if rest == "" {
			var err error
			if rest, err = p.take(typed, s); err != nil {
				return err
			}
		}
	}
	return p.apply(s, typed, rest)
}

// letters reads single letters run together: flags and counts one after
// another, ending at the first letter that takes a value, whose value is
// the rest of the argument or else the next argument.
func (p *parser) letters(arg, word string) error {
	for i := 0; i < len(word); i++ {
		key := word[i : i+1]
		typed := "-" + key
		if r := lookup.refuseShort[key]; r != nil {
			return r.refuse(typed)
		}
		s := lookup.short[key]
		if s == nil {
			return unknownLetter(typed, arg)
		}
		if s.kind == flag || s.kind == count {
			if err := p.apply(s, typed, ""); err != nil {
				return err
			}
			continue
		}
		rest := word[i+1:]
		if rest == "" && s.kind == value {
			var err error
			if rest, err = p.take(typed, s); err != nil {
				return err
			}
			return p.apply(s, typed, rest)
		}
		return hintLong(p.apply(s, typed, rest), word)
	}
	return nil
}

// hintLong adds a pointer to a long option when a value joined to a letter
// was refused and the whole word is close to a long name: "-prots 80" is
// far more likely a slip for "-ports 80" than the port list "rots".
func hintLong(err error, word string) error {
	usage, isUsage := err.(*UsageError)
	if !isUsage {
		return err
	}
	if near := nearest(word, lookup.longNames()); near != "" {
		return usagef("%s. If you meant the option --%s, check its spelling", usage.Msg, near)
	}
	return err
}

// take consumes the next argument as the value of an option.
func (p *parser) take(typed string, s *spec) (string, error) {
	if p.next >= len(p.args) {
		return "", needsValue(typed, s)
	}
	v := p.args[p.next]
	p.next++
	return v, nil
}

// apply stores one option and puts the option's name on any error.
func (p *parser) apply(s *spec, typed, v string) error {
	if s.kind == value && v == "" {
		return needsValue(typed, s)
	}
	if err := s.apply(p.opts, v); err != nil {
		if _, refused := err.(*RefusedError); refused {
			return err
		}
		return usagef("%s: %v. For example: %s", typed, err, exampleOf(s))
	}
	return nil
}

// needsValue builds the error for an option given without its value.
func needsValue(typed string, s *spec) error {
	return usagef("%s needs a value (%s). For example: %s", typed, s.arg, exampleOf(s))
}

// unknownLong builds the error for a long name that is not in the table,
// with the nearest known name when one is close.
func unknownLong(name string) error {
	if near := nearest(name, lookup.longNames()); near != "" {
		return usagef("unknown option --%s; did you mean --%s? See -h for every option", output.Echo(name), near)
	}
	return usagef("unknown option --%s; see -h for every option", output.Echo(name))
}

// unknownLetter builds the error for a letter form that is not in the
// table, with the nearest long name when the whole argument is close to
// one.
func unknownLetter(typed, arg string) error {
	what := "unknown option " + output.Echo(typed)
	if typed != arg {
		what += " in " + output.Echo(arg)
	}
	if near := nearest(strings.TrimLeft(arg, "-"), lookup.longNames()); near != "" {
		return usagef("%s; did you mean --%s? See -h for every option", what, near)
	}
	return usagef("%s; see -h for every option", what)
}

// How far a mistyped name may be from the one suggested for it, in
// single-character edits. A short name gets less room: two edits turn almost
// any two letters into any other two, so a suggestion would be noise.
const (
	// maxSuggestDistance is the most edits allowed, for long names.
	maxSuggestDistance = 2
	// shortNameLength is the length below which only one edit is allowed.
	shortNameLength = 5
	// minSuggestLength is the length below which nothing is suggested.
	minSuggestLength = 3
)

// suggestDistance returns how many edits may separate a typed name of the
// given length from a suggestion.
func suggestDistance(length int) int {
	switch {
	case length < minSuggestLength:
		return 0
	case length < shortNameLength:
		return 1
	default:
		return maxSuggestDistance
	}
}

// nearest returns the candidate closest to name within the distance its
// length allows, or "".
func nearest(name string, candidates []string) string {
	best, bestDistance := "", suggestDistance(len(name))+1
	for _, c := range candidates {
		if d := editDistance(name, c); d < bestDistance {
			best, bestDistance = c, d
		}
	}
	return best
}

// editDistance is the number of single-character insertions, deletions and
// substitutions that turn a into b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
