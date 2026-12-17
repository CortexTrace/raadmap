package vuln

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/realnet"
)

// Request pacing, from the NVD's developer guidance ("Start here", read
// 2026-12-15): without a key the public limit is 5 requests in a rolling 30
// seconds and a six-second pause between requests is recommended; with a
// key the limit is 50 in 30 seconds and a pause of a few seconds is still
// asked for.
//
// The pause is counted from the end of one request to the start of the
// next. Counted from start to start, six seconds puts a sixth request on
// the very edge of the 30-second window, and the first real update had
// three of its 54 requests refused for arriving too fast.
const (
	// IntervalWithoutKey is the pause between requests when no API key is
	// set.
	IntervalWithoutKey = 6 * time.Second
	// IntervalWithKey is the pause between requests when an API key is set.
	IntervalWithKey = 2 * time.Second
)

// Slowing down after a refusal. The published limit is not the whole story
// (the first real update was refused about once in every sixteen requests
// at the recommended pause), so the updater adapts instead of trusting one
// number: each refusal for arriving too fast lengthens the pause for the
// rest of the update.
const (
	// paceStep is added to the pause between paced requests each time the
	// server refuses one for arriving too fast.
	paceStep = time.Second
	// maxExtraPace bounds what refusals can add to the pause.
	maxExtraPace = 6 * time.Second
)

// Retry policy for a download that fails in a way that may pass.
const (
	// maxAttempts is how many times one request is tried.
	maxAttempts = 5
	// firstRetryWait is the wait before the second attempt; it doubles
	// for each attempt after that, up to maxRetryWait.
	firstRetryWait = 10 * time.Second
	maxRetryWait   = 2 * time.Minute
	// rateLimitWait is the wait after the server refuses a request for
	// arriving too fast: the length of the NVD's rolling window.
	rateLimitWait = 30 * time.Second
)

// Limits on what one download may send, so a wrong or hostile server
// cannot fill memory or disk.
const (
	// maxNVDPageBytes bounds one page of vulnerability records. A full
	// page of 2,000 records is usually under 40 MiB.
	maxNVDPageBytes = 256 << 20
	// maxKEVBytes bounds the catalogue of known exploited vulnerabilities
	// (about 1.5 MiB in 2026).
	maxKEVBytes = 64 << 20
	// maxEPSSCompressedBytes and maxEPSSBytes bound the scores file as
	// downloaded (about 2.5 MiB) and as unpacked (about 10 MiB).
	maxEPSSCompressedBytes = 64 << 20
	maxEPSSBytes           = 512 << 20
)

// requestTimeout bounds one request, headers and body together.
const requestTimeout = 10 * time.Minute

// maxRedirects is how many redirects one request may follow.
const maxRedirects = 5

// apiKeyHeader is the request header the NVD reads an API key from.
const apiKeyHeader = "apiKey"

// messageHeader is the response header in which the NVD explains a
// refused request.
const messageHeader = "message"

// maxMessageLen bounds how much of a server's explanation is repeated.
const maxMessageLen = 200

// DefaultUserAgent identifies the updater to the servers it downloads from.
const DefaultUserAgent = "RaadMap vulnerability index update (+https://github.com/CortexTrace/raadmap)"

// errTooLarge marks a response that went past its size limit.
var errTooLarge = errors.New("the response is larger than the limit")

// fetcher downloads the public data: it paces requests, retries the ones
// that may succeed later, bounds every response and keeps the API key out
// of anything it reports.
type fetcher struct {
	// client sends the requests.
	client *http.Client
	// userAgent is sent with every request.
	userAgent string
	// sleep waits, or returns early when the context ends.
	sleep func(ctx context.Context, d time.Duration) error
	// now reads the clock.
	now func() time.Time
	// lastPaced is when the last paced request finished, answered or not.
	lastPaced time.Time
	// extraPace is what refusals for arriving too fast have added to the
	// pause between paced requests.
	extraPace time.Duration
}

// newFetcher builds a fetcher. A nil client gives one with a request
// timeout. Whatever client is given, its redirects follow the rules of
// checkRedirect and its requests leave through a guardedTransport.
func newFetcher(client *http.Client, userAgent string) *fetcher {
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	checked := *client
	checked.CheckRedirect = checkRedirect
	checked.Transport = guardedTransport{next: transportOf(client)}
	if userAgent == "" {
		userAgent = DefaultUserAgent
	}
	return &fetcher{client: &checked, userAgent: userAgent, sleep: sleepContext, now: time.Now}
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
const downloadWay = "vuln: a download"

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

// sleepContext waits for d, or returns the context's error if it ends first.
func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// checkRedirect allows a redirect only to an address checkEndpoint accepts,
// and never lets a request that carries an API key leave the host it was
// sent to, so the key cannot be handed to another server.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if err := checkEndpoint(req.URL); err != nil {
		return err
	}
	first := via[0]
	if first.Header.Get(apiKeyHeader) != "" && req.URL.Host != first.URL.Host {
		return fmt.Errorf("refused a redirect from %s to %s: the request carries an API key", first.URL.Host, req.URL.Host)
	}
	return nil
}

// checkEndpoint refuses an address that is not HTTPS. Plain HTTP is allowed
// only to this machine, which is what the tests use.
func checkEndpoint(u *url.URL) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if host := u.Hostname(); host == "localhost" || isLoopback(host) {
			return nil
		}
	}
	return fmt.Errorf("refused %s://%s: downloads must use HTTPS", u.Scheme, u.Host)
}

// isLoopback reports whether host is a loopback address.
func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// request describes one download.
type request struct {
	// url is the address; it never holds the API key.
	url string
	// apiKey is sent in the NVD's header when not empty.
	apiKey string
	// pace is the least time since the previous paced request; zero for a
	// request that needs no pacing.
	pace time.Duration
	// limit is the most bytes the response body may hold.
	limit int64
}

// get downloads one address and hands the bounded body to handle. A
// failure that may pass (a network error, a busy or rate-limiting server,
// a body cut short) is retried with growing waits; anything else is
// returned at once. handle may be called more than once, so it must start
// afresh each time.
func (f *fetcher) get(ctx context.Context, r request, handle func(body io.Reader) error) error {
	parsed, err := url.Parse(r.url)
	if err != nil {
		return err
	}
	if err := checkEndpoint(parsed); err != nil {
		return err
	}
	wait := firstRetryWait
	var last error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := f.paceRequest(ctx, r.pace); err != nil {
			return err
		}
		retryAfter, err := f.once(ctx, r, handle)
		if r.pace > 0 {
			f.lastPaced = f.now()
		}
		if err == nil {
			return nil
		}
		var again *retryable
		if !errors.As(err, &again) || ctx.Err() != nil {
			return err
		}
		if again.tooFast && r.pace > 0 {
			f.extraPace = min(f.extraPace+paceStep, maxExtraPace)
		}
		last = again.cause
		if attempt == maxAttempts {
			break
		}
		pause := max(wait, retryAfter)
		if err := f.sleep(ctx, min(pause, maxRetryWait)); err != nil {
			return err
		}
		wait = min(wait*2, maxRetryWait)
	}
	return fmt.Errorf("%s: gave up after %d attempts: %w", r.url, maxAttempts, last)
}

// paceRequest waits until pace, and whatever refusals have added to it,
// has passed since the last paced request finished. The first paced
// request goes out at once.
func (f *fetcher) paceRequest(ctx context.Context, pace time.Duration) error {
	if pace <= 0 || f.lastPaced.IsZero() {
		return ctx.Err()
	}
	if err := f.sleep(ctx, pace+f.extraPace-f.now().Sub(f.lastPaced)); err != nil {
		return err
	}
	return ctx.Err()
}

// retryable wraps a failure worth another attempt.
type retryable struct {
	// cause is the failure.
	cause error
	// tooFast reports that the server refused the request for arriving
	// too fast.
	tooFast bool
}

// Error returns the cause's message.
func (r *retryable) Error() string { return r.cause.Error() }

// Unwrap returns the cause.
func (r *retryable) Unwrap() error { return r.cause }

// once sends the request one time. It returns how long the server asked
// the client to wait, when it did.
func (f *fetcher) once(ctx context.Context, r request, handle func(io.Reader) error) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", f.userAgent)
	req.Header.Set("Accept", "*/*")
	if r.apiKey != "" {
		req.Header.Set(apiKeyHeader, r.apiKey)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, &retryable{cause: scrub(err, r.apiKey)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError(resp, r)
	}
	body := &boundedReader{reader: resp.Body, remaining: r.limit}
	if err := handle(body); err != nil {
		if errors.Is(err, errTooLarge) {
			return 0, fmt.Errorf("%s: %w (%d bytes)", r.url, errTooLarge, r.limit)
		}
		if body.failed != nil && ctx.Err() == nil {
			// The connection broke while the body was being read.
			return 0, &retryable{cause: fmt.Errorf("%s: %w", r.url, body.failed)}
		}
		return 0, fmt.Errorf("%s: %w", r.url, err)
	}
	return 0, nil
}

// statusError turns a response that is not 200 into an error, marking the
// statuses that may pass as retryable.
func statusError(resp *http.Response, r request) (time.Duration, error) {
	err := fmt.Errorf("%s: the server answered %d %s%s", r.url, resp.StatusCode, http.StatusText(resp.StatusCode), serverMessage(resp))
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusForbidden:
		// The NVD's firewall refuses requests that arrive too fast.
		return max(retryAfter(resp), rateLimitWait), &retryable{cause: err, tooFast: true}
	case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return retryAfter(resp), &retryable{cause: err}
	}
	return 0, err
}

// retryAfter reads a Retry-After header given in seconds.
func retryAfter(resp *http.Response) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After")))
	if err != nil || seconds <= 0 {
		return 0
	}
	return min(time.Duration(seconds)*time.Second, maxRetryWait)
}

// serverMessage returns the server's own explanation of a refusal, cleaned
// and bounded because it is untrusted text.
func serverMessage(resp *http.Response) string {
	message := cleanText(resp.Header.Get(messageHeader), maxMessageLen)
	if message == "" {
		return ""
	}
	return " (" + message + ")"
}

// scrub removes the API key from an error's text, in case a transport ever
// quotes request headers.
func scrub(err error, apiKey string) error {
	if apiKey == "" || !strings.Contains(err.Error(), apiKey) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), apiKey, "[API key removed]"))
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
		if err != nil && err != io.EOF {
			b.failed = err
		}
		if err == nil {
			return 0, nil
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.reader.Read(p)
	b.remaining -= int64(n)
	if err != nil && err != io.EOF {
		b.failed = err
	}
	return n, err
}
