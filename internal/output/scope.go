package output

import "strings"

// This file names the scopes a vulnerability can carry (Vulnerability.Scope).
// A scope is read from the vulnerability's own published description: it
// says the description places the fault somewhere other than the service
// that answered on the port. A scoped entry is still a lead. One that is
// known to be exploited is listed first, with every other match known to be
// exploited, and no limit cuts it. The rest are listed after the unscoped
// entries. A limit on a long list keeps the highest scores whatever the
// scope; the readable report, the JSON lines, the XML and the HTML report
// then say how many matched in all (Record.VulnerabilitiesMatched). urgency.go gives the
// order and the rule for a cut.

// Scopes, for Vulnerability.Scope.
const (
	// ScopeClient marks a vulnerability whose published description names
	// only programs of the product that a person runs (its client programs
	// and tools) and none that serve. The service on the port is the
	// server, so such a fault concerns the machine's users, not the port.
	ScopeClient = "client"
	// ScopeModulePrefix begins the scope of a vulnerability whose published
	// description names an optional module of the product and no core part:
	// "module:mod_example". It applies only where that module is loaded.
	// When the description names several modules they all follow, in the
	// order named, separated by ScopeModuleSeparator.
	ScopeModulePrefix = "module:"
	// ScopeModuleSeparator separates the modules of one scope.
	ScopeModuleSeparator = ","
)

// Kinds of scope, in the order the reports list them once the matches known
// to be exploited have been put first: what may apply to the service, then
// what needs a module, then what concerns only the client programs, then any
// scope this version does not know.
const (
	// ScopeKindService is the kind of an entry with no scope.
	ScopeKindService = iota
	// ScopeKindModule is the kind of an entry that needs a module.
	ScopeKindModule
	// ScopeKindClient is the kind of a client-side entry.
	ScopeKindClient
	// ScopeKindOther is the kind of an entry whose scope is not one of the
	// values above.
	ScopeKindOther
)

// What a scope means, in the words the readable reports print above the
// entries that carry it.
const (
	// ScopeModuleNote explains the entries that need a module.
	ScopeModuleNote = "the published description of each places the fault in an optional module, named on its line. " +
		"It applies only where that module is loaded."
	// ScopeClientNote explains the client-side entries.
	ScopeClientNote = "the published description of each names only client programs of the product and none of its server, " +
		"so it concerns the people who run those programs, not this service."
	// ScopeOtherNote explains entries whose scope this version does not
	// know.
	ScopeOtherNote = "each carries a scope, named on its line, that this version of RaadMap does not explain."
)

// Words a line of a readable report uses for a scoped entry. They are on the
// entry's own line because an entry known to be exploited is listed at the
// head of the list, away from the line that explains its kind of scope.
const (
	// ScopeClientWord marks a client-side entry.
	ScopeClientWord = "client-side"
	// ScopeModuleWord goes before the modules an entry needs.
	ScopeModuleWord = "needs "
	// ScopeOtherWord goes before a scope this version does not know.
	ScopeOtherWord = "scope "
)

// scopeHeadings gives, for each kind of scope, the line the readable reports
// print above the entries that carry it: a label and what the scope means.
var scopeHeadings = map[int]string{
	ScopeKindModule: "Needs a module: " + ScopeModuleNote,
	ScopeKindClient: "Client-side: " + ScopeClientNote,
	ScopeKindOther:  "Other scope: " + ScopeOtherNote,
}

// ScopeHeading returns the line printed above the entries of one kind of
// scope, or "" for ScopeKindService, whose entries need no explanation. The
// scan's readable report and the lookup command both print it.
func ScopeHeading(kind int) string {
	return scopeHeadings[kind]
}

// ModuleScope builds the Scope value for a vulnerability whose description
// names these modules. It returns "" when no module is named.
func ModuleScope(modules []string) string {
	if len(modules) == 0 {
		return ""
	}
	return ScopeModulePrefix + strings.Join(modules, ScopeModuleSeparator)
}

// ScopeKind sorts a Scope value into one of the ScopeKind constants.
func ScopeKind(scope string) int {
	switch {
	case scope == "":
		return ScopeKindService
	case scope == ScopeClient:
		return ScopeKindClient
	case len(ScopeModules(scope)) > 0:
		return ScopeKindModule
	default:
		return ScopeKindOther
	}
}

// ScopeModules returns the modules a Scope value names, or nil when the
// value is not a module scope.
func ScopeModules(scope string) []string {
	list, ok := strings.CutPrefix(scope, ScopeModulePrefix)
	if !ok || list == "" {
		return nil
	}
	return strings.Split(list, ScopeModuleSeparator)
}
