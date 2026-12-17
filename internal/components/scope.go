package components

import (
	"slices"

	"github.com/cortextrace/raadmap/internal/output"
)

// named is what a description names of one product.
type named struct {
	// server and core report that a program that serves, or a part every
	// installation has, appears anywhere in the description.
	server, core bool
	// modules lists the optional modules named, in the order named, once
	// each.
	modules []string
	// unstated reports that a module is named whose project does not say
	// whether it is there by default. Like a core part it withholds every
	// scope: a description that names it is not about an optional module
	// alone, nor about a client program alone.
	unstated bool
	// client reports that a client program is named as a program (see
	// mention).
	client bool
	// anyClient reports that a client program's name appears at all, even
	// inside a path or a general phrase. Such a use gives no client scope,
	// and it still withholds the module scope: a description that mentions
	// the client side in any way is not about a module alone.
	anyClient bool
}

// Scope reads a vulnerability's published description and says whether it
// places the fault somewhere other than the service itself:
//
//   - output.ScopeClient when the description names one or more of the
//     product's client programs and nothing of its server: no server
//     program, no core part and no module, optional or of unstated
//     default;
//   - a module scope (output.ModuleScope) when it names one or more of the
//     product's optional modules, no core part, no client program and no
//     module of unstated default. A server program beside the module does
//     not change this: a module runs inside the server;
//   - "" in every other case, which is also the answer for a nil product.
//
// A module of unstated default (the table's "unstated" lists) is one the
// project's documentation does not say is loaded by default and does not
// say is left out. Alone it gives no scope, as a name the table does not
// know gives none. Beside an optional module it withholds that module's
// scope, because the description then also places the fault in a part that
// may well be loaded everywhere; the match stays in the main list, which is
// the safe direction.
//
// Names are matched as whole words and exactly as the table spells them, so
// the program "ssh" is not found in "SSH", the protocol, nor in "ssh-agent".
// A client program's name counts only where it is used as a program (see
// mention): "ssh" does not count in "~/.ssh/config", "ssh://host" or "an ssh
// connection". Every other name counts wherever it appears.
//
// The reading is of names only, not of meaning: it can be wrong, which is
// why a scope never hides a match known to be exploited, and why the
// readable report, the JSON lines, the XML and the HTML report count the
// matches a limit left out.
func (p *Product) Scope(description string) string {
	if p == nil {
		return ""
	}
	found := p.namedIn(description)
	switch {
	case found.core || found.unstated:
		// A part every installation has, or may have for all the project
		// says, is named: the fault is not placed elsewhere alone.
		return ""
	case len(found.modules) > 0 && !found.anyClient:
		return output.ModuleScope(found.modules)
	case found.client && !found.server && len(found.modules) == 0:
		return output.ScopeClient
	}
	return ""
}

// namedIn collects the product's components a description names.
func (p *Product) namedIn(description string) named {
	var found named
	for _, m := range mentions(description) {
		switch p.kindOf[m.word] {
		case kindServer:
			found.server = true
		case kindCore:
			found.core = true
		case kindUnstated:
			found.unstated = true
		case kindClient:
			found.anyClient = true
			found.client = found.client || m.namesClient()
		case kindModules:
			if !slices.Contains(found.modules, m.word) {
				found.modules = append(found.modules, m.word)
			}
		}
	}
	return found
}
