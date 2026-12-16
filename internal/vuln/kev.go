package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// maxKEVEntries bounds the catalogue of known exploited vulnerabilities
// (about 1,500 entries in 2026).
const maxKEVEntries = 1_000_000

// maxDetailLen bounds a source's own statement of its version or date.
const maxDetailLen = 80

// kevCatalogue is the catalogue as CISA publishes it. Only the fields
// RaadMap reads are declared; see the catalogue's published schema.
type kevCatalogue struct {
	// CatalogVersion and DateReleased identify the release.
	CatalogVersion string `json:"catalogVersion"`
	DateReleased   string `json:"dateReleased"`
	// Vulnerabilities lists the entries.
	Vulnerabilities []struct {
		CVEID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

// exploitedSet is what an update keeps of the catalogue: the identifiers in
// it. It is also the layout of the staged catalogue file.
type exploitedSet struct {
	// Detail is the catalogue's own version and release date.
	Detail string `json:"detail"`
	// Fetched is when the download finished.
	Fetched time.Time `json:"fetched"`
	// IDs are the identifiers of the vulnerabilities in the catalogue.
	IDs []string `json:"ids"`
}

// fetchExploited downloads the catalogue of known exploited
// vulnerabilities and keeps the identifiers in it.
func (u *updater) fetchExploited(ctx context.Context) (exploitedSet, error) {
	var catalogue kevCatalogue
	err := u.fetch.get(ctx, request{url: u.opts.Endpoints.KEV, limit: maxKEVBytes}, func(body io.Reader) error {
		catalogue = kevCatalogue{}
		return json.NewDecoder(body).Decode(&catalogue)
	})
	if err != nil {
		return exploitedSet{}, err
	}
	if len(catalogue.Vulnerabilities) > maxKEVEntries {
		return exploitedSet{}, fmt.Errorf("the catalogue lists %d entries, more than the limit of %d", len(catalogue.Vulnerabilities), maxKEVEntries)
	}
	set := exploitedSet{Detail: cleanText("catalogue version "+catalogue.CatalogVersion+", released "+catalogue.DateReleased, maxDetailLen)}
	seen := map[string]bool{}
	for _, entry := range catalogue.Vulnerabilities {
		if vulnerabilityID.MatchString(entry.CVEID) && !seen[entry.CVEID] {
			seen[entry.CVEID] = true
			set.IDs = append(set.IDs, entry.CVEID)
		}
	}
	if len(set.IDs) == 0 {
		return exploitedSet{}, fmt.Errorf("%s: the catalogue holds no entries", u.opts.Endpoints.KEV)
	}
	return set, nil
}
