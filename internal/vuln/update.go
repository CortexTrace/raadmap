package vuln

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/cortextrace/raadmap/internal/cpe"
)

// MinUpdateInterval is the least time between two updates. The NVD asks
// that automated refreshes run no more than once every two hours; an
// update asked for sooner does nothing unless Options.Force is set.
const MinUpdateInterval = 2 * time.Hour

// Endpoints are the addresses an update downloads from.
type Endpoints struct {
	// NVD is the base address of the NVD's vulnerability API, version 2.0.
	NVD string
	// KEV is the catalogue of known exploited vulnerabilities, as JSON.
	KEV string
	// EPSS is the daily exploitation probability scores file.
	EPSS string
}

// DefaultEndpoints returns the sources' own published addresses.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		NVD:  "https://services.nvd.nist.gov/rest/json/cves/2.0",
		KEV:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EPSS: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
	}
}

// Options configure Update.
type Options struct {
	// Dir is the index directory. It is created when missing.
	Dir string
	// Products are the product identifiers to build the index for,
	// usually cpe.Table.ProductIDs. The same list is asked for whatever
	// has been scanned, so an update says nothing about any target.
	Products []cpe.ID
	// APIKey is an optional NVD API key, which raises the request limit.
	// It is sent only to the NVD, in a request header, and is never
	// written to disk or to any message.
	APIKey string
	// Force runs the update even when the index is newer than
	// MinUpdateInterval, and discards a half-finished earlier update
	// instead of continuing it.
	Force bool
	// WithoutKEV and WithoutEPSS leave a source out, for a network that
	// cannot reach it. Known-exploited status then comes only from what
	// the NVD's own records say, and likelihood is left empty.
	WithoutKEV  bool
	WithoutEPSS bool
	// Endpoints override the sources' addresses; the zero value means
	// DefaultEndpoints. Every address must use HTTPS, except on this
	// machine.
	Endpoints Endpoints
	// HTTPClient sends the requests; nil means a client with a request
	// timeout. Its redirect policy is replaced by the updater's own, and
	// in a test its requests may go to this machine only (see
	// guardedTransport).
	HTTPClient *http.Client
	// UserAgent identifies the updater; empty means DefaultUserAgent.
	UserAgent string
	// Progress, when set, is called as the update advances.
	Progress func(Event)
	// Now reads the clock: for the time the index is stamped with and for
	// the age of what is already in the directory. Nil means time.Now. A
	// test sets it to build an index that is the same on every run.
	Now func() time.Time
}

// Event reports one step of an update.
type Event struct {
	// Source is SourceNVD, SourceKEV or SourceEPSS.
	Source string
	// Product is the product identifier the step was for (NVD only).
	Product string
	// Done and Total count the products handled so far (NVD only).
	Done  int
	Total int
	// Records is how many records the step kept.
	Records int
	// Resumed reports that the step's result was already on disk from an
	// earlier, interrupted update and was not downloaded again.
	Resumed bool
}

// FreshError is returned by Update when the index is newer than
// MinUpdateInterval and Options.Force is not set. Nothing was downloaded.
type FreshError struct {
	// Built is when the index in place was finished.
	Built time.Time
	// Next is the earliest time an update will run without Force.
	Next time.Time
}

// Error explains why nothing was done.
func (e *FreshError) Error() string {
	return fmt.Sprintf("the index was built at %s, less than %s ago; the next update is due after %s (the NVD asks for no more than one automated refresh every two hours)",
		e.Built.Format(time.RFC3339), MinUpdateInterval, e.Next.Format(time.RFC3339))
}

// updater carries one run of Update.
type updater struct {
	// opts are the run's options, with defaults filled in.
	opts Options
	// fetch downloads.
	fetch *fetcher
	// now reads the clock.
	now func() time.Time
}

// Update downloads the public vulnerability data for the given products
// into opts.Dir and replaces the index there in one step. It runs only
// when called: a scan never downloads anything.
//
// An interrupted update leaves its finished parts in a staging folder, and
// the next Update continues from them. The index in place stays in use
// until the new one is complete, so a failed update never leaves half an
// index. Update returns the manifest of the index it wrote, or a
// *FreshError when the index in place is too recent to refresh.
func Update(ctx context.Context, opts Options) (Manifest, error) {
	u, err := newUpdater(opts)
	if err != nil {
		return Manifest{}, err
	}
	return u.run(ctx)
}

// newUpdater checks the options and fills in the defaults.
func newUpdater(opts Options) (*updater, error) {
	if opts.Dir == "" {
		return nil, errors.New("vulnerability update: no index directory given")
	}
	if len(opts.Products) == 0 {
		return nil, errors.New("vulnerability update: no products to build the index for")
	}
	defaults := DefaultEndpoints()
	if opts.Endpoints.NVD == "" {
		opts.Endpoints.NVD = defaults.NVD
	}
	if opts.Endpoints.KEV == "" {
		opts.Endpoints.KEV = defaults.KEV
	}
	if opts.Endpoints.EPSS == "" {
		opts.Endpoints.EPSS = defaults.EPSS
	}
	for _, address := range []string{opts.Endpoints.NVD, opts.Endpoints.KEV, opts.Endpoints.EPSS} {
		parsed, err := url.Parse(address)
		if err != nil {
			return nil, fmt.Errorf("vulnerability update: %w", err)
		}
		if err := checkEndpoint(parsed); err != nil {
			return nil, fmt.Errorf("vulnerability update: %w", err)
		}
	}
	opts.Products = sortedUnique(opts.Products)
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &updater{opts: opts, fetch: newFetcher(opts.HTTPClient, opts.UserAgent), now: now}, nil
}

// sortedUnique returns the identifiers sorted and without repeats, so the
// order of work does not depend on the caller.
func sortedUnique(ids []cpe.ID) []cpe.ID {
	seen := map[cpe.ID]bool{}
	var out []cpe.ID
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// interval is the pause between requests to the NVD: the documented pause
// for the key in use, and none for an address on this machine.
func (u *updater) interval() time.Duration {
	if parsed, err := url.Parse(u.opts.Endpoints.NVD); err == nil {
		if host := parsed.Hostname(); host == "localhost" || isLoopback(host) {
			return 0
		}
	}
	if u.opts.APIKey != "" {
		return IntervalWithKey
	}
	return IntervalWithoutKey
}

// stamp returns the current time as a manifest records it: in UTC, to the
// second.
func (u *updater) stamp() time.Time {
	return u.now().UTC().Truncate(time.Second)
}

// report calls the progress callback when one is set.
func (u *updater) report(e Event) {
	if u.opts.Progress != nil {
		u.opts.Progress(e)
	}
}

// run performs the update under the directory's lock.
func (u *updater) run(ctx context.Context) (Manifest, error) {
	dir := u.opts.Dir
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return Manifest{}, fmt.Errorf("vulnerability update: %w", err)
	}
	held, err := acquireLock(dir, u.now())
	if err != nil {
		return Manifest{}, fmt.Errorf("vulnerability update: %w", err)
	}
	defer held.release()

	if !u.opts.Force {
		if current, err := ReadManifest(dir); err == nil {
			if age := u.now().Sub(current.Built); age >= 0 && age < MinUpdateInterval {
				return current, &FreshError{Built: current.Built, Next: current.Built.Add(MinUpdateInterval)}
			}
		}
	}
	stage, err := u.openStaging()
	if err != nil {
		return Manifest{}, fmt.Errorf("vulnerability update: %w", err)
	}
	built, err := u.download(ctx, stage)
	if err != nil {
		return Manifest{}, fmt.Errorf("vulnerability update: %w", err)
	}
	manifest, err := publish(dir, built.data, built.manifest, u.now())
	if err != nil {
		return Manifest{}, fmt.Errorf("vulnerability update: %w", err)
	}
	os.RemoveAll(filepath.Join(dir, stagingFolder))
	return manifest, nil
}

// built is a finished download, ready to publish.
type built struct {
	// data is the index content.
	data data
	// manifest describes it; publish fills in the rest.
	manifest Manifest
}

// download fetches every part that is not already staged and assembles
// the index content.
func (u *updater) download(ctx context.Context, stage *staging) (built, error) {
	d := data{Schema: SchemaVersion, Records: map[string]record{}, Products: map[string][]applicability{}}
	m := Manifest{}
	var newest time.Time
	for i, id := range u.opts.Products {
		records, resumed, err := u.product(ctx, stage, id)
		if err != nil {
			return built{}, err
		}
		if records.Fetched.After(newest) {
			newest = records.Fetched
		}
		for cve, rec := range records.Records {
			d.Records[cve] = rec
		}
		d.Products[id.String()] = records.Applicability
		m.Products = append(m.Products, id.String())
		u.report(Event{Source: SourceNVD, Product: id.String(), Done: i + 1, Total: len(u.opts.Products), Records: len(records.Applicability), Resumed: resumed})
	}
	m.Vulnerabilities = len(d.Records)
	m.Sources = append(m.Sources, SourceInfo{Name: SourceNVD, URL: u.opts.Endpoints.NVD, Fetched: newest, Records: len(d.Records)})

	if !u.opts.WithoutKEV {
		info, err := u.applyExploited(ctx, stage, d)
		if err != nil {
			return built{}, err
		}
		m.Sources = append(m.Sources, info)
	}
	if !u.opts.WithoutEPSS {
		info, err := u.applyLikelihoods(ctx, stage, d)
		if err != nil {
			return built{}, err
		}
		m.Sources = append(m.Sources, info)
	}
	return built{data: d, manifest: m}, nil
}

// product returns one product's records, from the staging folder when an
// earlier update already fetched them and from the NVD otherwise.
func (u *updater) product(ctx context.Context, stage *staging, id cpe.ID) (productRecords, bool, error) {
	var records productRecords
	if stage.load(stage.productFile(id), &records) && records.Product == id.String() {
		return records, true, nil
	}
	records, err := u.fetchProduct(ctx, id)
	if err != nil {
		return productRecords{}, false, err
	}
	records.Fetched = u.stamp()
	if err := stage.save(stage.productFile(id), records); err != nil {
		return productRecords{}, false, err
	}
	return records, false, nil
}

// applyExploited marks the records that are in the catalogue of known
// exploited vulnerabilities.
func (u *updater) applyExploited(ctx context.Context, stage *staging, d data) (SourceInfo, error) {
	var set exploitedSet
	resumed := stage.load(stagedKEVFile, &set) && len(set.IDs) > 0
	if !resumed {
		var err error
		if set, err = u.fetchExploited(ctx); err != nil {
			return SourceInfo{}, err
		}
		set.Fetched = u.stamp()
		if err := stage.save(stagedKEVFile, set); err != nil {
			return SourceInfo{}, err
		}
	}
	marked := 0
	for _, id := range set.IDs {
		if rec, ok := d.Records[id]; ok {
			rec.Exploited = true
			d.Records[id] = rec
			marked++
		}
	}
	u.report(Event{Source: SourceKEV, Records: marked, Resumed: resumed})
	return SourceInfo{Name: SourceKEV, URL: u.opts.Endpoints.KEV, Fetched: set.Fetched, Records: len(set.IDs), Detail: set.Detail}, nil
}

// applyLikelihoods sets each record's published probability of
// exploitation.
func (u *updater) applyLikelihoods(ctx context.Context, stage *staging, d data) (SourceInfo, error) {
	wanted := make(map[string]bool, len(d.Records))
	for id := range d.Records {
		wanted[id] = true
	}
	var scores likelihoods
	resumed := stage.load(stagedEPSSFile, &scores) && scores.Rows > 0
	if !resumed {
		var err error
		if scores, err = u.fetchLikelihoods(ctx, wanted); err != nil {
			return SourceInfo{}, err
		}
		scores.Fetched = u.stamp()
		if err := stage.save(stagedEPSSFile, scores); err != nil {
			return SourceInfo{}, err
		}
	}
	applied := 0
	for id, score := range scores.Scores {
		if rec, ok := d.Records[id]; ok && score >= 0 && score <= 1 {
			rec.Likelihood = score
			d.Records[id] = rec
			applied++
		}
	}
	u.report(Event{Source: SourceEPSS, Records: applied, Resumed: resumed})
	return SourceInfo{Name: SourceEPSS, URL: u.opts.Endpoints.EPSS, Fetched: scores.Fetched, Records: scores.Rows, Detail: scores.Detail}, nil
}
