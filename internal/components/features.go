package components

import (
	"slices"
	"sort"

	"github.com/cortextrace/raadmap/internal/output"
)

// This file is about what a scan itself observed on a port. A module scope
// says a match applies only where a module is loaded. When the scan saw the
// module's feature at work on the port, it has seen the module loaded there,
// and the scope no longer holds anything back.
//
// The features below are the vocabulary: what a record can show. Which
// module each feature shows, for which product, is said in
// db/components.yaml under "shows", never here.

// Features a scan can observe on a port.
const (
	// FeatureTLS: the port completed a TLS handshake.
	FeatureTLS = "tls"
	// FeatureHTTP2: the port chose HTTP/2 when it was offered through ALPN.
	FeatureHTTP2 = "http2"
)

// knownFeatures is the set of Feature constants, for checking the table.
var knownFeatures = map[string]bool{FeatureTLS: true, FeatureHTTP2: true}

// featureNames lists the Feature constants in order, for a message.
func featureNames() []string {
	names := make([]string, 0, len(knownFeatures))
	for name := range knownFeatures {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Lift takes out of a module scope the modules the observed features show
// to be loaded, and returns what is left: the scope of the modules still
// unseen, or "" when every module named was seen, which lists the match
// with the unscoped ones. Any other scope, and any scope when no feature
// was observed or the product is nil, is returned unchanged: a client scope
// is about another program and nothing seen on the port changes it.
func (p *Product) Lift(scope string, features []string) string {
	modules := output.ScopeModules(scope)
	if p == nil || len(modules) == 0 || len(features) == 0 {
		return scope
	}
	var unseen []string
	for _, module := range modules {
		if !p.shows(features, module) {
			unseen = append(unseen, module)
		}
	}
	if len(unseen) == len(modules) {
		return scope
	}
	return output.ModuleScope(unseen)
}

// shows reports whether any of the features shows the module to be loaded.
func (p *Product) shows(features []string, module string) bool {
	for _, feature := range features {
		if slices.Contains(p.shownBy[feature], module) {
			return true
		}
	}
	return false
}
