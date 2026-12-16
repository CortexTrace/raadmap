package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/cpe"
)

// Limits on what is kept from one product's records.
const (
	// maxRecordsPerProduct bounds how many records one product may have.
	// The largest product in the database has a few thousand.
	maxRecordsPerProduct = 200_000
	// maxPagesPerProduct bounds how many pages are read for one product.
	maxPagesPerProduct = 500
	// maxCriteriaPerRecord bounds the statements kept for one
	// vulnerability and product. Old records list every release by name
	// and can run to hundreds.
	maxCriteriaPerRecord = 5_000
	// maxCompanions bounds the products remembered beside a conditional
	// statement.
	maxCompanions = 64
	// maxBoundLen bounds one version bound or component.
	maxBoundLen = 80
)

// statusRejected marks a record its publisher withdrew.
const statusRejected = "Rejected"

// Metric types the NVD gives a score: the primary source's, or another's.
const metricPrimary = "Primary"

// Operators of an applicability statement.
const operatorAnd = "AND"

// apiPage is one page of the NVD's vulnerability API, version 2.0. Only
// the fields RaadMap reads are declared; the decoder skips the rest.
type apiPage struct {
	// ResultsPerPage, StartIndex and TotalResults drive the paging.
	ResultsPerPage int `json:"resultsPerPage"`
	StartIndex     int `json:"startIndex"`
	TotalResults   int `json:"totalResults"`
	// Timestamp is when the server produced the page.
	Timestamp string `json:"timestamp"`
	// Vulnerabilities holds the records.
	Vulnerabilities []struct {
		CVE apiRecord `json:"cve"`
	} `json:"vulnerabilities"`
}

// apiRecord is one vulnerability as the API sends it.
type apiRecord struct {
	ID         string `json:"id"`
	Published  string `json:"published"`
	VulnStatus string `json:"vulnStatus"`
	// Descriptions holds the description in one or more languages.
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	// Metrics holds the scores, by scoring-system version.
	Metrics struct {
		V40 []apiMetric `json:"cvssMetricV40"`
		V31 []apiMetric `json:"cvssMetricV31"`
		V30 []apiMetric `json:"cvssMetricV30"`
		V2  []apiMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	// Configurations holds the applicability statements.
	Configurations []apiConfiguration `json:"configurations"`
	// CISAExploitAdd is the date the vulnerability entered the catalogue
	// of known exploited vulnerabilities, when it is in it.
	CISAExploitAdd string `json:"cisaExploitAdd"`
}

// apiMetric is one published score.
type apiMetric struct {
	// Type is "Primary" for the source the NVD treats as authoritative.
	Type string `json:"type"`
	// CVSSData holds the score and, from version 3, the band.
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	// BaseSeverity is where version 2 keeps the band.
	BaseSeverity string `json:"baseSeverity"`
}

// apiConfiguration is one applicability statement: groups of product
// names, joined by an operator.
type apiConfiguration struct {
	Operator string    `json:"operator"`
	Negate   bool      `json:"negate"`
	Nodes    []apiNode `json:"nodes"`
}

// apiNode is one group of product names.
type apiNode struct {
	Operator string     `json:"operator"`
	Negate   bool       `json:"negate"`
	CPEMatch []apiMatch `json:"cpeMatch"`
}

// apiMatch is one product name with an optional version range.
type apiMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// productRecords is what an update keeps for one product: the records with
// a statement about it. It is also the layout of a staged product file.
type productRecords struct {
	// Product is the product identifier.
	Product string `json:"product"`
	// Fetched is when the download finished.
	Fetched time.Time `json:"fetched"`
	// Records holds each vulnerability's details by identifier.
	Records map[string]record `json:"records"`
	// Applicability holds each vulnerability's statements.
	Applicability []applicability `json:"applicability"`
}

// fetchProduct downloads every record with a statement about one product,
// page by page, and reduces each to what matching needs.
func (u *updater) fetchProduct(ctx context.Context, id cpe.ID) (productRecords, error) {
	out := productRecords{Product: id.String(), Records: map[string]record{}}
	seen := map[string]bool{}
	pages := 0
	for start := 0; ; {
		var page apiPage
		err := u.fetch.get(ctx, request{url: u.nvdURL(id, start), apiKey: u.opts.APIKey, pace: u.interval(), limit: maxNVDPageBytes},
			func(body io.Reader) error {
				page = apiPage{}
				return json.NewDecoder(body).Decode(&page)
			})
		if err != nil {
			return productRecords{}, err
		}
		if page.TotalResults < 0 || page.TotalResults > maxRecordsPerProduct {
			return productRecords{}, fmt.Errorf("%s: the server reports %d records, more than the limit of %d", id, page.TotalResults, maxRecordsPerProduct)
		}
		for _, item := range page.Vulnerabilities {
			if app, rec, ok := reduce(item.CVE, id); ok && !seen[app.ID] {
				seen[app.ID] = true
				out.Records[app.ID] = rec
				out.Applicability = append(out.Applicability, app)
			}
		}
		start += len(page.Vulnerabilities)
		if start >= page.TotalResults {
			break
		}
		if len(page.Vulnerabilities) == 0 {
			return productRecords{}, fmt.Errorf("%s: the server sent an empty page after %d of %d records", id, start, page.TotalResults)
		}
		if pages++; pages >= maxPagesPerProduct {
			return productRecords{}, fmt.Errorf("%s: more than %d pages of records", id, maxPagesPerProduct)
		}
	}
	sort.Slice(out.Applicability, func(i, j int) bool { return out.Applicability[i].ID < out.Applicability[j].ID })
	return out, nil
}

// nvdURL builds the address of one page of one product's records. The
// product is given as a shortened CPE name, which the API matches against
// the statements of every record; withdrawn records are left out.
func (u *updater) nvdURL(id cpe.ID, start int) string {
	match := cpe.Prefix + id.String()
	return u.opts.Endpoints.NVD + "?virtualMatchString=" + url.QueryEscape(match) + "&noRejected&startIndex=" + strconv.Itoa(start)
}

// reduce turns one downloaded record into what the index keeps about it
// for one product. It reports false when the record is withdrawn, has a
// malformed identifier or holds no statement that the product itself is
// vulnerable.
func reduce(r apiRecord, id cpe.ID) (applicability, record, bool) {
	if !vulnerabilityID.MatchString(r.ID) || r.VulnStatus == statusRejected {
		return applicability{}, record{}, false
	}
	criteria := criteriaFor(r.Configurations, id)
	if len(criteria) == 0 {
		return applicability{}, record{}, false
	}
	score, band := bestScore(r)
	return applicability{ID: r.ID, Criteria: criteria}, record{
		Published: dateOnly(r.Published),
		Severity:  band,
		Score:     score,
		Exploited: strings.TrimSpace(r.CISAExploitAdd) != "",
		Summary:   summarise(englishDescription(r)),
	}, true
}

// englishDescription returns the record's English description, or its
// first one when none is marked English.
func englishDescription(r apiRecord) string {
	for _, d := range r.Descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(r.Descriptions) > 0 {
		return r.Descriptions[0].Value
	}
	return ""
}

// bestScore picks the score to report: the primary source's before any
// other, and among those the newest scoring-system version. It returns the
// base score and the published band in lower case.
func bestScore(r apiRecord) (float64, string) {
	newestFirst := [][]apiMetric{r.Metrics.V40, r.Metrics.V31, r.Metrics.V30, r.Metrics.V2}
	for _, wantPrimary := range []bool{true, false} {
		for _, metrics := range newestFirst {
			for _, m := range metrics {
				if (m.Type == metricPrimary) != wantPrimary {
					continue
				}
				if m.CVSSData.BaseScore < 0 || m.CVSSData.BaseScore > 10 {
					continue
				}
				band := severityBand(m.CVSSData.BaseSeverity)
				if band == "" {
					band = severityBand(m.BaseSeverity)
				}
				return m.CVSSData.BaseScore, band
			}
		}
	}
	return 0, ""
}

// criteriaFor collects the statements that say the product itself is
// vulnerable. A statement inside an AND applies only in combination with
// the other products named there, which are recorded in Criterion.With; a
// statement about one edition or build keeps that limit in Criterion.Only.
// A negated statement cannot be applied from a version alone and is
// skipped.
func criteriaFor(configurations []apiConfiguration, id cpe.ID) []Criterion {
	var out []Criterion
	seen := map[string]bool{}
	for _, configuration := range configurations {
		if configuration.Negate {
			continue
		}
		for nodeIndex, node := range configuration.Nodes {
			if node.Negate {
				continue
			}
			for matchIndex, m := range node.CPEMatch {
				c, ok := criterionFor(m, id)
				if !ok {
					continue
				}
				c.With = companions(configuration, nodeIndex, matchIndex, id)
				key := fmt.Sprintf("%v", c)
				if seen[key] || len(out) >= maxCriteriaPerRecord {
					continue
				}
				seen[key] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// criterionFor reads one product name with its range. It reports false
// when the name is not marked vulnerable, is not for this product, or
// cannot be read.
func criterionFor(m apiMatch, id cpe.ID) (Criterion, bool) {
	if !m.Vulnerable {
		return Criterion{}, false
	}
	name, err := cpe.Parse(m.Criteria)
	if err != nil || name.ID != id {
		return Criterion{}, false
	}
	c := Criterion{
		Version:        component(name.Version),
		Update:         component(name.Update),
		StartIncluding: bound(m.VersionStartIncluding),
		StartExcluding: bound(m.VersionStartExcluding),
		EndIncluding:   bound(m.VersionEndIncluding),
		EndExcluding:   bound(m.VersionEndExcluding),
		Only:           limits(name),
	}
	return c, true
}

// limits returns the edition and build words a published name limits its
// statement to, each cleaned and bounded like any other downloaded text.
func limits(name cpe.Name) []string {
	var out []string
	for _, limit := range name.Limits() {
		if word := cleanText(limit, maxBoundLen); word != "" {
			out = append(out, word)
		}
	}
	return out
}

// component stores a name component compactly: Any is stored as "".
func component(value string) string {
	if isAny(value) || len(value) > maxBoundLen {
		return ""
	}
	return value
}

// bound cleans one version bound.
func bound(value string) string {
	return cleanText(value, maxBoundLen)
}

// companions lists the other products a statement depends on: every name
// in the other groups when the groups are joined by AND, and the other
// names of its own group when that group is itself an AND. The result is
// sorted, without repeats and bounded.
func companions(configuration apiConfiguration, nodeIndex, matchIndex int, self cpe.ID) []string {
	set := map[string]bool{}
	add := func(m apiMatch) {
		if name, err := cpe.Parse(m.Criteria); err == nil && name.ID != self {
			set[name.ID.String()] = true
		}
	}
	if strings.EqualFold(configuration.Operator, operatorAnd) {
		for i, node := range configuration.Nodes {
			if i == nodeIndex {
				continue
			}
			for _, m := range node.CPEMatch {
				add(m)
			}
		}
	}
	if node := configuration.Nodes[nodeIndex]; strings.EqualFold(node.Operator, operatorAnd) {
		for i, m := range node.CPEMatch {
			if i != matchIndex {
				add(m)
			}
		}
	}
	if len(set) == 0 {
		return nil
	}
	list := make([]string, 0, len(set))
	for item := range set {
		list = append(list, item)
	}
	sort.Strings(list)
	if len(list) > maxCompanions {
		list = list[:maxCompanions]
	}
	return list
}
