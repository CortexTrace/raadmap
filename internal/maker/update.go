package maker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Options controls an update of the local copy.
type Options struct {
	// Dir is the directory the copy is kept in.
	Dir string
	// Force downloads the listings even when the copy in place is younger
	// than MinRefreshAge.
	Force bool
	// Registries are the listings to download; nil means Registries().
	Registries []Registry
	// Client sends the requests; nil means a client with a request
	// timeout. Redirects are always checked, whatever the client says,
	// and in a test its requests may go to this machine only (see
	// guardedTransport).
	Client *http.Client
	// UserAgent is sent with every request; empty means DefaultUserAgent.
	UserAgent string
	// Progress, when set, is called after each listing has been read.
	Progress func(Event)
	// Now reads the clock; nil means time.Now.
	Now func() time.Time

	// sleep and maxBytes let the tests replace the waits and lower the
	// bound on a listing's size.
	sleep    func(ctx context.Context, d time.Duration) error
	maxBytes int64
}

// Event reports one listing downloaded and read.
type Event struct {
	// Registry is the IEEE's name for the listing.
	Registry string
	// Blocks is how many assignments were kept.
	Blocks int
	// Skipped is how many rows could not be read.
	Skipped int
}

// FreshError reports that an update did nothing because the copy in place
// is younger than MinRefreshAge.
type FreshError struct {
	// Fetched is when the copy in place was downloaded.
	Fetched time.Time
	// Next is when an update will download again without being forced.
	Next time.Time
}

// Error says why nothing was downloaded.
func (e *FreshError) Error() string {
	return fmt.Sprintf("the copy was downloaded at %s, less than %s ago", e.Fetched.UTC().Format(time.RFC3339), MinRefreshAge)
}

// Update downloads the IEEE's listings and replaces the local copy in
// opts.Dir with them in one step. The copy in place stays as it is until
// every listing has arrived and been read, so a failed or interrupted
// update changes nothing. It returns the new copy, or a *FreshError when
// the copy in place is too young to download again.
func Update(ctx context.Context, opts Options) (*Table, error) {
	if opts.Dir == "" {
		return nil, errors.New("no directory given for the IEEE registry")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	if !opts.Force {
		if fresh := Fresh(opts.Dir, now()); fresh != nil {
			return nil, fresh
		}
	}
	registries := opts.Registries
	if registries == nil {
		registries = Registries()
	}
	table := newTable()
	downloader := newDownloader(opts.Client, opts.UserAgent)
	if opts.sleep != nil {
		downloader.sleep = opts.sleep
	}
	if opts.maxBytes > 0 {
		downloader.maxBytes = opts.maxBytes
	}
	for i, registry := range registries {
		if i > 0 {
			if err := downloader.sleep(ctx, pauseBetweenListings); err != nil {
				return nil, err
			}
		}
		event, err := table.download(ctx, downloader, registry)
		if err != nil {
			return nil, err
		}
		if opts.Progress != nil {
			opts.Progress(event)
		}
	}
	table.fetched = now().UTC().Truncate(time.Second)
	if err := table.save(opts.Dir); err != nil {
		return nil, err
	}
	return table, nil
}

// Fresh reports whether the copy in dir is too young to download again at
// now: it returns a *FreshError when the copy is younger than
// MinRefreshAge, and nil when there is no copy, when it cannot be read, or
// when it is old enough.
func Fresh(dir string, now time.Time) *FreshError {
	current, err := Load(dir)
	if err != nil {
		return nil
	}
	if age := now.Sub(current.fetched); age >= 0 && age < MinRefreshAge {
		return &FreshError{Fetched: current.fetched, Next: current.fetched.Add(MinRefreshAge)}
	}
	return nil
}

// download fetches one registry's listing and adds its blocks to the
// table.
func (t *Table) download(ctx context.Context, d *downloader, registry Registry) (Event, error) {
	var blocks []block
	var skipped int
	err := d.get(ctx, registry.URL, func(body io.Reader) error {
		var err error
		blocks, skipped, err = parseListing(body, registry)
		return err
	})
	if err != nil {
		return Event{}, fmt.Errorf("the %s listing: %w", registry.Name, err)
	}
	for _, b := range blocks {
		t.add(registry.PrefixBits, b.prefix, b.organisation)
	}
	t.sources = append(t.sources, Source{Registry: registry.Name, URL: registry.URL, Blocks: len(blocks)})
	return Event{Registry: registry.Name, Blocks: len(blocks), Skipped: skipped}, nil
}
