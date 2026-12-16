package maker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/cortextrace/raadmap/internal/realnet"
)

// DefaultUserAgent identifies the update to the IEEE's server, honestly
// and with an address to find out more.
const DefaultUserAgent = "RaadMap vendor registry update (+https://github.com/cortextrace/raadmap)"

// Limits on one download, so a wrong or hostile server cannot fill memory
// or hold the update for ever.
const (
	// maxListingBytes bounds one listing, with a wide margin: all four
	// listings together made a copy of under 2 MiB in December 2026.
	maxListingBytes = 64 << 20
	// requestTimeout bounds one request, headers and body together.
	requestTimeout = 5 * time.Minute
	// maxRedirects is how many redirects one request may follow.
	maxRedirects = 5
)

// Trying again after a failure that may pass.
const (
	// maxAttempts is how many times one listing is asked for.
	maxAttempts = 3
	// firstRetryWait is the wait before the second attempt; it doubles
	// for the third.
	firstRetryWait = 2 * time.Second
)

// pauseBetweenListings is the wait between one listing and the next. The
// IEEE states no limit on requests; a pause keeps four downloads from
// arriving as a burst.
const pauseBetweenListings = time.Second

// errTooLarge marks an answer that went past its size limit.
var errTooLarge = errors.New("the answer is larger than the limit")

// errRefused marks an address the downloader will not fetch from. Trying
// again cannot change that, so such a failure is never retried.
var errRefused = errors.New("refused")

// downloader fetches the listings: it accepts HTTPS only, bounds every
// answer and tries again when a failure may pass.
type downloader struct {
	// client sends the requests.
	client *http.Client
	// userAgent is sent with every request.
	userAgent string
	// sleep waits, or returns early when the context ends.
	sleep func(ctx context.Context, d time.Duration) error
	// maxBytes bounds one listing.
	maxBytes int64
}

// newDownloader builds a downloader. A nil client gives one with a
// request timeout. Whatever client is given, its redirects follow the
// rules of checkRedirect and its requests leave through a guardedTransport.
func newDownloader(client *http.Client, userAgent string) *downloader {
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	checked := *client
	checked.CheckRedirect = checkRedirect
	checked.Transport = guardedTransport{next: transportOf(client)}
	if userAgent == "" {
		userAgent = DefaultUserAgent
	}
	return &downloader{client: &checked, userAgent: userAgent, sleep: sleepContext, maxBytes: maxListingBytes}
}

// transportOf returns what sends a client's requests: its own transport,
// or the one of the standard library when it names none.
func transportOf(client *http.Client) http.RoundTripper {
	if client.Transport == nil {
		return http.DefaultTransport
	}
	return client.Transport
}

// downloadWay names this way out of the machine to the guard.
const downloadWay = "maker: a download"

// guardedTransport sends each request through next, after asking the
// guard that keeps the tests off the real network (internal/realnet). A
// download is the real network: a test may send one to this machine only,
// which is where its own servers listen. In a program built for use the
// guard is off and every request passes.
//
// The first request and every request a redirect leads to pass through
// here, so a server on this machine cannot send a test elsewhere.
type guardedTransport struct {
	// next sends the request.
	next http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (g guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	realnet.MayReachHost(downloadWay, req.URL.Hostname())
	return g.next.RoundTrip(req)
}

// sleepContext waits for d, or returns the context's error if it ends
// first.
func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// checkRedirect follows a redirect only to an address checkEndpoint
// accepts, and only a few times.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: stopped after %d redirects", errRefused, maxRedirects)
	}
	return checkEndpoint(req.URL)
}

// checkEndpoint refuses an address that is not HTTPS. Plain HTTP is
// allowed only to this machine, which is what the tests use.
func checkEndpoint(u *url.URL) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if host := u.Hostname(); host == "localhost" || isLoopback(host) {
			return nil
		}
	}
	return fmt.Errorf("%w %s://%s: downloads must use HTTPS", errRefused, u.Scheme, u.Host)
}

// isLoopback reports whether host is a loopback address.
func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// retryable wraps a failure worth another attempt.
type retryable struct {
	// cause is the failure.
	cause error
}

// Error returns the cause's message.
func (r *retryable) Error() string { return r.cause.Error() }

// Unwrap returns the cause.
func (r *retryable) Unwrap() error { return r.cause }

// get downloads one address and hands the bounded body to handle. A
// network error or a busy server is tried again after a growing wait;
// anything else is returned at once. handle may be called more than once,
// so it must start afresh each time.
func (d *downloader) get(ctx context.Context, address string, handle func(body io.Reader) error) error {
	parsed, err := url.Parse(address)
	if err != nil {
		return err
	}
	if err := checkEndpoint(parsed); err != nil {
		return err
	}
	wait := firstRetryWait
	for attempt := 1; ; attempt++ {
		err := d.once(ctx, address, handle)
		var again *retryable
		if err == nil || !errors.As(err, &again) || ctx.Err() != nil {
			return err
		}
		if attempt == maxAttempts {
			return fmt.Errorf("%s: gave up after %d attempts: %w", address, maxAttempts, again.cause)
		}
		if err := d.sleep(ctx, wait); err != nil {
			return err
		}
		wait *= 2
	}
}

// once sends the request one time.
func (d *downloader) once(ctx context.Context, address string, handle func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", d.userAgent)
	req.Header.Set("Accept", "text/csv, */*")
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errRefused) {
			return err
		}
		return &retryable{cause: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError(resp, address)
	}
	body := &boundedReader{reader: resp.Body, remaining: d.maxBytes}
	if err := handle(body); err != nil {
		if body.failed != nil && ctx.Err() == nil {
			// The connection broke while the body was being read.
			return &retryable{cause: fmt.Errorf("%s: %w", address, body.failed)}
		}
		return fmt.Errorf("%s: %w", address, err)
	}
	return nil
}

// statusError turns an answer that is not 200 into an error, marking the
// statuses that may pass as worth another attempt.
func statusError(resp *http.Response, address string) error {
	err := fmt.Errorf("%s: the server answered %d %s", address, resp.StatusCode, http.StatusText(resp.StatusCode))
	switch resp.StatusCode {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return &retryable{cause: err}
	}
	return err
}

// boundedReader reads at most remaining bytes and then fails with
// errTooLarge. It remembers a failure of the underlying reader, so the
// caller can tell a broken connection from bad content.
type boundedReader struct {
	// reader is the response body.
	reader io.Reader
	// remaining is how many more bytes may be read.
	remaining int64
	// failed is the underlying reader's error, other than io.EOF.
	failed error
}

// Read implements io.Reader.
func (b *boundedReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		// Only a further byte proves the body is too large.
		var one [1]byte
		n, err := b.reader.Read(one[:])
		if n > 0 {
			return 0, errTooLarge
		}
		return 0, b.note(err)
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.reader.Read(p)
	b.remaining -= int64(n)
	return n, b.note(err)
}

// note remembers a failure of the underlying reader and passes it on.
func (b *boundedReader) note(err error) error {
	if err != nil && err != io.EOF {
		b.failed = err
	}
	return err
}
