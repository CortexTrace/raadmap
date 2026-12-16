package components

import (
	"fmt"
	"slices"
	"strings"
)

// This file holds the rules a component name must pass when the table is
// loaded. A name under "client" or "modules" gives a vulnerability a scope,
// so it must not be a name a description could use by chance. A name under
// "server", "core" or "unstated" only withholds a scope, so a chance use of
// it errs in the safe direction and the rule is not applied to it.

// maxNameLen bounds one component name.
const maxNameLen = 64

// minScopeNameLen is the fewest characters a client or module name may have
// without a reason: a shorter one, such as a two-letter program name, turns
// up in descriptions as a label or an abbreviation.
const minScopeNameLen = 3

// isComponentName reports whether name is one word as Product.Scope reads
// words: letters, digits, hyphens and underscores, with a letter or digit at
// each end. A name of any other shape could never be found in a description.
func isComponentName(name string) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isWordByte(name[i]) {
			return false
		}
	}
	return !isJoiner(name[0]) && !isJoiner(name[len(name)-1])
}

// givesScope reports whether a name of this kind gives a vulnerability a
// scope when a description names it. The other kinds only withhold one.
func givesScope(kind string) bool {
	return kind == kindClient || kind == kindModules
}

// checkScopeName refuses a client or module name that a description could
// use by chance: one shorter than minScopeNameLen or an ordinary English
// word (see isOrdinaryWord). reason is what the name's list says under
// "safe" for it; a reason there accepts the name, because whoever wrote the
// row has said why a chance use cannot be read as the program.
func checkScopeName(kind, name, reason string) error {
	if !givesScope(kind) || strings.TrimSpace(reason) != "" {
		return nil
	}
	switch {
	case len(name) < minScopeNameLen:
		return fmt.Errorf("%s name %q is shorter than %d characters, so a description could use it by chance; leave it out, or say under \"safe\" why it cannot be misread",
			kind, name, minScopeNameLen)
	case isOrdinaryWord(name):
		return fmt.Errorf("%s name %q is an ordinary English word, so a description could use it by chance; leave it out, or say under \"safe\" why it cannot be misread",
			kind, name)
	}
	return nil
}

// checkSafeKeys checks that every reason under a list's "safe" is for a
// name of that list and says something.
func checkSafeKeys(kind string, g group) error {
	var problems []string
	for name, reason := range g.Safe {
		switch {
		case !slices.Contains(g.Names, name):
			problems = append(problems, fmt.Sprintf("%q is not a name of the list", name))
		case strings.TrimSpace(reason) == "":
			problems = append(problems, fmt.Sprintf("%q has no reason", name))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("the %s list from %q, under \"safe\": %s", kind, g.Source, strings.Join(problems, "; "))
}

// isOrdinaryWord reports whether name, in any capitals, is in the list of
// ordinary English words below.
func isOrdinaryWord(name string) bool {
	return ordinaryWords[strings.ToLower(name)]
}

// ordinaryWords is the set of words in ordinaryWordList.
var ordinaryWords = func() map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(ordinaryWordList) {
		set[word] = true
	}
	return set
}()

// ordinaryWordList is RaadMap's own list of ordinary English words that a
// program could plausibly be named after, in lower case and alphabetical
// order. It is a guard, not a dictionary: it catches the common cases, and
// whoever adds a row still has to ask whether a name could be used by
// chance. Add a word here when a new row shows one is missing.
const ordinaryWordList = `
about access account action active add address admin agent alert alias all
allow and any apply archive ask attach audit auth back backup balance bank
base basic batch bind block board boot box branch bridge browse buffer build
bundle call cancel capture case cat chain change channel chat check choose
clean clear click client clock clone close cloud code collect command commit
common compare compile config confirm connect console contact control convert
copy core count cover create cut data date debug default delete deploy design
desk detail detect device dial dig direct disk display doc domain done door
down download draft draw drive drop dump edit eject email enable end engine
enter erase error event exchange exit expand expect export extend extract
fail fast fetch field file fill filter find finger finish fire first fix flag
flash flow flush focus fold follow force forget fork form format forward frame
free from front full gate get give global group grow guard guess guide halt
hand handle hash head help hide hold home hook host idle image import include
index info init input insert inspect install issue item job join jump keep
key kill label last launch layer lead learn leave less level light limit line
link list listen load local lock log login logout look loop mail main make
man manage map mark mask master match measure meet merge message meter mix
mode model modify monitor more mount move name need net new next node none
note notify null number object off offer open option order out output owner
pack page paint pair panel parse part pass paste patch path pause peer pick
ping pipe place plan play plug point policy poll pool port post power press
print probe process profile program project prompt protect proxy pull push
put query queue quick quit quota range rate raw reach read ready record
reduce refresh region register reject relay release reload remote remove
rename render repair repeat replace reply report request reset resize resolve
rest restore result resume return review ring role roll root route rule run
safe sample save scale scan schedule scope screen script search secure seek
select send sense server service session set setup shape share shell shift
show shut sign signal simple site size skip sleep slice slot snap socket sort
source space spawn speed split spool stack stage stamp stand start stat state
station status step stop store stream string strip style submit switch sync
system table tag tail take talk tap target task tell term test text the tidy
time tool top touch trace track trade transfer trap tree trim trust try tune
tunnel turn type undo unit unlock update upgrade upload use user value verify
view visit wait wake walk wall want warn watch web who window wipe wire with
work wrap write yes zero zone
`
