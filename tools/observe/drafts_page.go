package main

import (
	"fmt"
	"regexp"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/probe"
	"github.com/cortextrace/raadmap/internal/probe/httpmsg"
)

// pageDrafts proposes application fingerprints from an HTTP answer's page:
// one that matches the page title and one that matches the generator meta
// element, where the page has them. Like every draft, they are a starting
// point: a contributor checks whether the title really names a product (and
// not, say, a site's own name) before an entry enters the database.
func pageDrafts(c config, ref string, index int, r probe.Response) []fingerprint.Entry {
	answer, ok := httpmsg.Parse(r.Data)
	if !ok {
		return nil
	}
	var drafts []fingerprint.Entry
	for _, part := range []struct{ name, value string }{
		{fingerprint.PartTitle, answer.Title()},
		{fingerprint.PartGenerator, answer.Generator()},
	} {
		if part.value == "" {
			continue
		}
		drafts = append(drafts, fingerprint.Entry{
			ID:      fmt.Sprintf("%s-draft-%d-%s", c.family, index, part.name),
			Service: serviceFor(r),
			Probe:   r.Probe,
			Part:    part.name,
			Layer:   fingerprint.LayerApplication,
			Match:   "^" + regexp.QuoteMeta(part.value) + "$",
			Product: "REVIEW",
			Source:  fingerprint.Source{Kind: fingerprint.KindObserved, Image: ref, Detail: "draft from tools/observe; review before merging"},
		})
	}
	return drafts
}
