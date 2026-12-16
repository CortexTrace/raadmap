package vuln

import (
	"slices"

	"github.com/cortextrace/raadmap/internal/components"
	"github.com/cortextrace/raadmap/internal/cpe"
	"github.com/cortextrace/raadmap/internal/output"
)

// This file works out what one record names and looks each of those
// products up. A record names one product, or two when a front server (for
// example a reverse proxy) answered before the application behind it.

// alpnHTTP2 is the name a server selects through ALPN when it will speak
// HTTP/2 over TLS (RFC 9113, section 3.1).
const alpnHTTP2 = "h2"

// subject is one product a record names that the table has identifiers for.
type subject struct {
	// product is the name as the record gives it, for example "nginx".
	product string
	// version is the version the product stated; empty when it stated none.
	version string
	// entry is the product's row of the table.
	entry cpe.Entry
	// features lists what the scan observed of this product on the port,
	// as the components.Feature constants name it.
	features []string
}

// subjectsOf lists the products a record names that the table has
// identifiers for: the record's own product first, then its front server.
// What the scan observed on the port is said of the product that answered
// it: the front server when there is one, because the connection ends
// there and says nothing of the application behind it.
func subjectsOf(r output.Record, table *cpe.Table) []subject {
	named := []subject{{product: r.Product, version: r.Version}}
	if r.Via != nil {
		named = append(named, subject{product: r.Via.Product, version: r.Via.Version})
	}
	named[len(named)-1].features = featuresOf(r)
	var subjects []subject
	for _, s := range named {
		entry, ok := table.Product(s.product)
		if !ok || len(entry.IDs) == 0 {
			continue
		}
		s.entry = entry
		subjects = append(subjects, s)
	}
	return subjects
}

// featuresOf lists what a record shows the scan observed on the port: that
// it answered over TLS, and that it chose HTTP/2 when offered it. Only what
// the record holds is used; nothing is assumed from a port number or a
// product's habits.
func featuresOf(r output.Record) []string {
	if r.TLS == nil {
		return nil
	}
	features := []string{components.FeatureTLS}
	if r.TLS.ALPN == alpnHTTP2 {
		features = append(features, components.FeatureHTTP2)
	}
	return features
}

// namesSeveralProducts reports whether a record names more than one
// product: its own and a front server's. On such a record every
// vulnerability says which of them it is for.
func namesSeveralProducts(r output.Record) bool {
	return r.Product != "" && r.Via != nil && r.Via.Product != ""
}

// anyVersion reports whether any of the subjects stated a version, which is
// what a lookup in the index needs.
func anyVersion(subjects []subject) bool {
	return slices.ContainsFunc(subjects, func(s subject) bool { return s.version != "" })
}

// identifiersOf returns a record's CPE 2.3 names without repeats: those of
// each product it names, in order, then those of the operating system the
// service itself states. The host carries the same operating system
// identifiers in Host.OSCPE (see AnnotateHosts); both come from the table.
func identifiersOf(r output.Record, subjects []subject, table *cpe.Table) []string {
	var names []string
	for _, s := range subjects {
		names = AppendNew(names, table.Names(s.product, s.version))
	}
	return AppendNew(names, table.OSNames(r.OS))
}

// matchSubjects looks every subject that stated a version up in the index
// and merges the answers into one, in reporting order and cut to the limit
// of opts. A record's products are looked up without a limit and the merged
// list is cut once, so the cut is made over the matches of them all; it
// never removes a match known to be exploited, and the list of records
// ruled out is never cut. stated says which systems the address's ports
// state. When tagProduct is set, each vulnerability and each record ruled
// out is marked with the product it was looked up for.
func matchSubjects(ix *Index, subjects []subject, stated []Source, table *cpe.Table, opts AnnotateOptions, tagProduct bool) Result {
	var merged Result
	for _, s := range subjects {
		if s.version == "" {
			continue
		}
		result := lookupEntry(ix, s, stated, table, opts.Components)
		if tagProduct {
			for i := range result.Vulnerabilities {
				result.Vulnerabilities[i].Product = s.product
			}
			for i := range result.RuledOutListed {
				result.RuledOutListed[i].Product = s.product
			}
		}
		merged.Vulnerabilities = append(merged.Vulnerabilities, result.Vulnerabilities...)
		merged.RuledOutListed = append(merged.RuledOutListed, result.RuledOutListed...)
		merged.Total += result.Total
		merged.Scoped += result.Scoped
		merged.KnownExploited += result.KnownExploited
		merged.Conditional += result.Conditional
		merged.RuledOut += result.RuledOut
		merged.RuledOutKnownExploited += result.RuledOutKnownExploited
		merged.Covered = merged.Covered || result.Covered
		merged.Uncovered = AppendNew(merged.Uncovered, result.Uncovered)
	}
	merged.Vulnerabilities = cut(merged.Vulnerabilities, opts.Limit)
	merged.RuledOutListed = output.SortedRuledOut(merged.RuledOutListed)
	return merged
}

// lookupEntry looks a subject's version up under every identifier
// vulnerability records for its table row are filed under, as one merged
// answer with every match in it. stated are the operating systems the
// address's services state, each with the port that states it, and table
// names them and gives their families.
func lookupEntry(ix *Index, s subject, stated []Source, table *cpe.Table, parts *components.Table) Result {
	names := make([]string, 0, len(s.entry.MatchIDs))
	for _, id := range s.entry.MatchIDs {
		names = append(names, cpe.NewName(id, "", "").String())
	}
	if len(names) == 0 {
		return Result{}
	}
	result, err := ix.Lookup(Query{CPE: names[0], Also: names[1:], Version: s.version, Platforms: platformsOf(stated),
		Sources: stated, Editions: s.entry.Editions, Table: table, Unmet: UnmetByScan, Limit: NoLimit, Components: parts,
		Features: s.features})
	if err != nil {
		// The names are built from the table's own identifiers, which
		// were validated when it was loaded, so this does not happen.
		return Result{}
	}
	return result
}
