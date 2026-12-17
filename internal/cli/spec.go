// Package cli reads RaadMap's command line. It has its own small parser
// because the forms people already type for a port scanner cannot be read by
// Go's flag package: a value joined to its letter (-p80, -T4), letters that
// belong together (-sV, -Pn, -oX), letters run together (-vv, -n6) and a
// bare dash used as a value (-p-, -oX -).
//
// Every option lives in one table. The parser, the help text and the tests
// that hold the reference documentation to account all read that table, so
// the three cannot drift apart. An option is in the table only if RaadMap
// does what it asks; spellings RaadMap does not serve are in a second table
// of refusals, each with the reason it is refused.
package cli

import (
	"fmt"
	"sort"
)

// kind says whether an option takes a value.
type kind int

const (
	// flag takes no value; a long form may still say =true or =false.
	flag kind = iota
	// value takes a value: joined to a short form, after "=" in a long
	// form, or else the next argument, whatever that argument looks like.
	value
	// joined takes a value only when it is joined to the short form; the
	// next argument is never consumed. It serves letters such as -PS, which
	// may stand alone or carry a list.
	joined
	// count may be repeated, each time raising a level (-v, -vv).
	count
)

// topic groups options in the help text.
type topic int

// Help topics, in the order they are printed.
const (
	topicTargets topic = iota
	topicPorts
	topicDiscovery
	topicIdentify
	topicTiming
	topicOutput
	topicOther
)

// topicTitles are the headings of the help text.
var topicTitles = map[topic]string{
	topicTargets:   "Targets",
	topicPorts:     "Ports",
	topicDiscovery: "Host discovery",
	topicIdentify:  "Scanning and service identification",
	topicTiming:    "Timing and speed",
	topicOutput:    "Output",
	topicOther:     "Other",
}

// spec describes one option.
type spec struct {
	// long are the names accepted with one dash or two. The first is
	// RaadMap's own name and the one the help text shows.
	long []string
	// short are the letter forms, without the dash: "p", "sV", "Pn", "oX".
	short []string
	// kind says whether the option takes a value, and arg names that value
	// in the help text.
	kind kind
	arg  string
	// topic and help place and describe the option in the help text; def is
	// the default the help text states, when there is one worth stating.
	topic topic
	help  string
	def   string
	// values are the only words the option's value may be, when it is one
	// of a fixed few, so that a shell can offer them; nil otherwise.
	values []string
	// apply stores the option. For a flag, v is "" or the text after "=".
	apply func(o *Options, v string) error
}

// refusalClass says why a spelling is refused.
type refusalClass int

const (
	// planned marks a feature RaadMap means to have and does not yet.
	planned refusalClass = iota
	// absent marks a feature RaadMap does not have and makes no promise of.
	absent
	// hiding marks an option whose purpose is to hide a scan from the
	// people defending the network. RaadMap will not offer these.
	hiding
)

// refusal describes a spelling RaadMap recognises and will not serve.
type refusal struct {
	// long and short are the spellings, as in spec.
	long  []string
	short []string
	// class and what say why and what: "what" completes the sentence
	// "RaadMap does not offer ...".
	class refusalClass
	what  string
	// instead, when set, points to what RaadMap offers in its place.
	instead string
}

// UsageError is a mistake in the command line.
type UsageError struct {
	// Msg says what is wrong and, where it helps, what to type instead.
	Msg string
}

// Error returns the message.
func (e *UsageError) Error() string { return e.Msg }

// usagef builds a UsageError.
func usagef(format string, args ...any) error {
	return &UsageError{Msg: fmt.Sprintf(format, args...)}
}

// RefusedError is returned for an option RaadMap recognises and will not
// serve. It is a kind of usage error with a fuller explanation.
type RefusedError struct {
	// Option is the spelling as typed.
	Option string
	// Msg is the full explanation.
	Msg string
}

// Error returns the explanation.
func (e *RefusedError) Error() string { return e.Msg }

// refuse builds the error for a refused spelling.
func (r *refusal) refuse(typed string) error {
	var msg string
	switch r.class {
	case planned:
		msg = fmt.Sprintf("%s is not implemented yet: RaadMap does not offer %s", typed, r.what)
	case hiding:
		msg = fmt.Sprintf("%s is out of scope: %s exists to hide a scan from the people defending a network, and RaadMap will not do that", typed, r.what)
	default:
		msg = fmt.Sprintf("%s is not available: RaadMap does not offer %s", typed, r.what)
	}
	if r.instead != "" {
		msg += ". " + r.instead
	}
	return &RefusedError{Option: typed, Msg: msg + "."}
}

// table is the lookup built from the option and refusal lists.
type table struct {
	long        map[string]*spec
	short       map[string]*spec
	refuseLong  map[string]*refusal
	refuseShort map[string]*refusal
}

// lookup is the table every parse uses; it is built once.
var lookup = buildTable(allSpecs(), refusals)

// buildTable indexes the lists and panics on a spelling used twice, which
// is a programming mistake the tests catch on their first run.
func buildTable(specs []*spec, refused []refusal) *table {
	t := &table{
		long: make(map[string]*spec), short: make(map[string]*spec),
		refuseLong: make(map[string]*refusal), refuseShort: make(map[string]*refusal),
	}
	claim := func(seen map[string]bool, name string) {
		if seen[name] {
			panic("cli: spelling defined twice: " + name)
		}
		seen[name] = true
	}
	longSeen, shortSeen := make(map[string]bool), make(map[string]bool)
	for _, s := range specs {
		for _, name := range s.long {
			claim(longSeen, name)
			t.long[name] = s
		}
		for _, name := range s.short {
			claim(shortSeen, name)
			t.short[name] = s
		}
	}
	for i := range refused {
		r := &refused[i]
		for _, name := range r.long {
			claim(longSeen, name)
			t.refuseLong[name] = r
		}
		for _, name := range r.short {
			claim(shortSeen, name)
			t.refuseShort[name] = r
		}
	}
	return t
}

// longNames returns every accepted long name, sorted, for suggestions.
func (t *table) longNames() []string {
	names := make([]string, 0, len(t.long))
	for name := range t.long {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
