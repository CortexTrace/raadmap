package vuln

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// roundTripFunc lets a function stand in for the network.
type roundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip implements http.RoundTripper.
func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// answer builds a response with a status, an optional header and a body.
func answer(status int, header http.Header, body string) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

// fakeClock records the waits a fetcher asks for and advances with them,
// so pacing and retry waits are tested without waiting.
type fakeClock struct {
	// at is the current time.
	at time.Time
	// waits lists every wait asked for, in order.
	waits []time.Duration
}

// sleep records a wait and moves the clock forward by it.
func (c *fakeClock) sleep(_ context.Context, d time.Duration) error {
	if d > 0 {
		c.waits = append(c.waits, d)
		c.at = c.at.Add(d)
	}
	return nil
}

// now reads the fake clock.
func (c *fakeClock) now() time.Time { return c.at }

// fakeFetcher returns a fetcher whose network is transport and whose clock
// is fake. The scripted transport takes the place of the guarded one: it
// answers every request itself and opens no connection, so the addresses
// these tests ask for belong to nobody and are never looked for.
func fakeFetcher(transport roundTripFunc) (*fetcher, *fakeClock) {
	clock := &fakeClock{at: time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)}
	f := newFetcher(nil, "")
	f.client.Transport = transport
	f.sleep, f.now = clock.sleep, clock.now
	return f, clock
}

// readAll is a handler that keeps the body.
func readAll(into *string) func(io.Reader) error {
	return func(body io.Reader) error {
		raw, err := io.ReadAll(body)
		*into = string(raw)
		return err
	}
}

// TestRetriesFailuresThatMayPass checks the retry waits: growing for a
// busy server, and at least the rate-limit window when requests arrive too
// fast.
func TestRetriesFailuresThatMayPass(t *testing.T) {
	statuses := []int{http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusTooManyRequests, http.StatusForbidden, http.StatusOK}
	calls := 0
	f, clock := fakeFetcher(func(*http.Request) (*http.Response, error) {
		status := statuses[calls]
		calls++
		return answer(status, nil, "payload"), nil
	})
	var body string
	if err := f.get(t.Context(), request{url: "https://nvd.example/api", limit: 100}, readAll(&body)); err != nil {
		t.Fatal(err)
	}
	if body != "payload" || calls != len(statuses) {
		t.Errorf("body %q after %d calls", body, calls)
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second}
	if len(clock.waits) != len(want) {
		t.Fatalf("waits = %v, want %v", clock.waits, want)
	}
	for i := range want {
		if clock.waits[i] != want[i] {
			t.Errorf("wait %d = %v, want %v", i, clock.waits[i], want[i])
		}
	}
}

// TestRateLimitWaitsTheWholeWindow checks that a refusal for arriving too
// fast waits at least the NVD's rolling window, and honours a longer
// Retry-After.
func TestRateLimitWaitsTheWholeWindow(t *testing.T) {
	headers := []http.Header{nil, {"Retry-After": []string{"45"}}}
	calls := 0
	f, clock := fakeFetcher(func(*http.Request) (*http.Response, error) {
		if calls < len(headers) {
			calls++
			return answer(http.StatusTooManyRequests, headers[calls-1], ""), nil
		}
		return answer(http.StatusOK, nil, "ok"), nil
	})
	var body string
	if err := f.get(t.Context(), request{url: "https://nvd.example/api", limit: 100}, readAll(&body)); err != nil {
		t.Fatal(err)
	}
	if len(clock.waits) != 2 || clock.waits[0] != rateLimitWait || clock.waits[1] != 45*time.Second {
		t.Errorf("waits = %v, want %v then 45s", clock.waits, rateLimitWait)
	}
}

// TestRefusalSlowsTheRestOfTheUpdate checks that each refusal for arriving
// too fast lengthens the pause between later paced requests, up to a
// bound, so an update does not keep running into the same limit.
func TestRefusalSlowsTheRestOfTheUpdate(t *testing.T) {
	refuse := 0
	f, clock := fakeFetcher(func(*http.Request) (*http.Response, error) {
		if refuse > 0 {
			refuse--
			return answer(http.StatusTooManyRequests, nil, ""), nil
		}
		return answer(http.StatusOK, nil, "ok"), nil
	})
	var body string
	paced := request{url: "https://nvd.example/api", pace: IntervalWithoutKey, limit: 100}
	get := func() []time.Duration {
		before := len(clock.waits)
		if err := f.get(t.Context(), paced, readAll(&body)); err != nil {
			t.Fatal(err)
		}
		return clock.waits[before:]
	}
	get() // The first paced request goes out at once.
	if waits := get(); len(waits) != 1 || waits[0] != IntervalWithoutKey {
		t.Fatalf("before any refusal: waits %v, want %v", waits, IntervalWithoutKey)
	}
	refuse = 1
	if waits := get(); len(waits) != 2 || waits[0] != IntervalWithoutKey || waits[1] != rateLimitWait {
		t.Fatalf("a refused request: waits %v, want the pause and then the window", waits)
	}
	if waits := get(); len(waits) != 1 || waits[0] != IntervalWithoutKey+paceStep {
		t.Errorf("after one refusal: waits %v, want %v", waits, IntervalWithoutKey+paceStep)
	}
	// Many refusals later the pause has stopped growing.
	for i := 0; i < 4; i++ {
		refuse = maxAttempts - 1
		get()
	}
	if waits := get(); len(waits) != 1 || waits[0] != IntervalWithoutKey+maxExtraPace {
		t.Errorf("after many refusals: waits %v, want the bound %v", waits, IntervalWithoutKey+maxExtraPace)
	}
}

// TestGivesUpAfterMaxAttempts checks that retrying ends.
func TestGivesUpAfterMaxAttempts(t *testing.T) {
	calls := 0
	f, _ := fakeFetcher(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("connection reset")
	})
	err := f.get(t.Context(), request{url: "https://nvd.example/api", limit: 100}, func(io.Reader) error { return nil })
	if err == nil || calls != maxAttempts || !strings.Contains(err.Error(), "gave up after") {
		t.Errorf("err = %v after %d calls, want giving up after %d", err, calls, maxAttempts)
	}
}

// TestClientErrorIsNotRetried checks that a request the server refuses as
// wrong fails at once, with the server's explanation cleaned.
func TestClientErrorIsNotRetried(t *testing.T) {
	calls := 0
	f, clock := fakeFetcher(func(*http.Request) (*http.Response, error) {
		calls++
		return answer(http.StatusNotFound, http.Header{"Message": []string{"Invalid \x1b[31mapiKey\x07."}}, ""), nil
	})
	err := f.get(t.Context(), request{url: "https://nvd.example/api", limit: 100}, func(io.Reader) error { return nil })
	if err == nil || calls != 1 || len(clock.waits) != 0 {
		t.Fatalf("err = %v after %d calls and waits %v; want one call and no wait", err, calls, clock.waits)
	}
	if strings.ContainsAny(err.Error(), "\x1b\x07") || !strings.Contains(err.Error(), "Invalid [31mapiKey .") {
		t.Errorf("the server's message must be cleaned: %q", err.Error())
	}
}

// TestOversizedResponseIsRefused checks the size limit.
func TestOversizedResponseIsRefused(t *testing.T) {
	f, _ := fakeFetcher(func(*http.Request) (*http.Response, error) {
		return answer(http.StatusOK, nil, strings.Repeat("x", 101)), nil
	})
	var body string
	err := f.get(t.Context(), request{url: "https://nvd.example/api", limit: 100}, readAll(&body))
	if !errors.Is(err, errTooLarge) {
		t.Fatalf("want errTooLarge, got %v", err)
	}
	exact, _ := fakeFetcher(func(*http.Request) (*http.Response, error) {
		return answer(http.StatusOK, nil, strings.Repeat("x", 100)), nil
	})
	if err := exact.get(t.Context(), request{url: "https://nvd.example/api", limit: 100}, readAll(&body)); err != nil || len(body) != 100 {
		t.Errorf("a response of exactly the limit must pass: %v, %d bytes", err, len(body))
	}
}

// TestRequestsArePaced checks the pause between requests to the NVD: six
// seconds without a key and two with one, and none for this machine.
func TestRequestsArePaced(t *testing.T) {
	for _, c := range []struct {
		key  string
		want time.Duration
	}{{"", IntervalWithoutKey}, {"made-up-key", IntervalWithKey}} {
		page := string(fixture(t, "nvd/a_apache_http_server.json"))
		f, clock := fakeFetcher(func(r *http.Request) (*http.Response, error) {
			if got := r.Header.Get(apiKeyHeader); got != c.key {
				t.Errorf("request carried key %q, want %q", got, c.key)
			}
			return answer(http.StatusOK, nil, page), nil
		})
		u, err := newUpdater(Options{Dir: t.TempDir(), Products: testProducts(), APIKey: c.key})
		if err != nil {
			t.Fatal(err)
		}
		u.fetch, u.now = f, clock.now
		for _, id := range testProducts() {
			if _, err := u.fetchProduct(t.Context(), id); err != nil {
				t.Fatal(err)
			}
		}
		if len(clock.waits) != len(testProducts())-1 {
			t.Fatalf("key %q: waits = %v, want one between each pair of requests", c.key, clock.waits)
		}
		for _, wait := range clock.waits {
			if wait != c.want {
				t.Errorf("key %q: waited %v between requests, want %v", c.key, wait, c.want)
			}
		}
	}
	local, err := newUpdater(Options{Dir: t.TempDir(), Products: testProducts(), Endpoints: Endpoints{NVD: "http://127.0.0.1:1/api"}})
	if err != nil {
		t.Fatal(err)
	}
	if local.interval() != 0 {
		t.Errorf("requests to this machine need no pause, got %v", local.interval())
	}
}

// TestPauseIsCountedFromTheEndOfARequest checks that the pause between
// paced requests starts when the earlier request has finished, so a slow
// answer never shortens it. Counted from the start, a sixth request could
// land inside the NVD's rolling 30-second window.
func TestPauseIsCountedFromTheEndOfARequest(t *testing.T) {
	const answerTime = 4 * time.Second
	var clock *fakeClock
	var starts []time.Time
	f, clock := fakeFetcher(func(*http.Request) (*http.Response, error) {
		starts = append(starts, clock.at)
		clock.at = clock.at.Add(answerTime)
		return answer(http.StatusOK, nil, "{}"), nil
	})
	var body string
	for i := 0; i < 6; i++ {
		if err := f.get(t.Context(), request{url: "https://nvd.example/api", pace: IntervalWithoutKey, limit: 100}, readAll(&body)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap != answerTime+IntervalWithoutKey {
			t.Errorf("request %d started %v after the one before, want %v", i+1, gap, answerTime+IntervalWithoutKey)
		}
	}
	const window, allowed = 30 * time.Second, 5
	for i := allowed; i < len(starts); i++ {
		if within := starts[i].Sub(starts[i-allowed]); within <= window {
			t.Errorf("requests %d to %d started within %v: more than %d in the rolling window", i-allowed+1, i+1, within, allowed)
		}
	}
	// An unpaced request (the catalogue, the scores file) neither waits
	// nor moves the pacing clock.
	waits := len(clock.waits)
	if err := f.get(t.Context(), request{url: "https://other.example/file", limit: 100}, readAll(&body)); err != nil {
		t.Fatal(err)
	}
	if len(clock.waits) != waits {
		t.Errorf("an unpaced request waited: %v", clock.waits[waits:])
	}
}

// TestKeyDoesNotFollowARedirect checks that a request carrying the API key
// is not redirected to another host.
func TestKeyDoesNotFollowARedirect(t *testing.T) {
	const key = "made-up-key-0123456789"
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = leaked || r.Header.Get(apiKeyHeader) != ""
		w.Write([]byte("{}"))
	}))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/elsewhere", http.StatusFound)
	}))
	defer first.Close()
	f := newFetcher(nil, "")
	f.sleep = func(context.Context, time.Duration) error { return nil }
	err := f.get(t.Context(), request{url: first.URL + "/api", apiKey: key, limit: 100}, func(io.Reader) error { return nil })
	if err == nil || leaked {
		t.Fatalf("err = %v, key reached the other host: %v", err, leaked)
	}
	if strings.Contains(err.Error(), key) {
		t.Errorf("error quotes the key: %v", err)
	}
	// Without a key the same redirect is followed.
	if err := f.get(t.Context(), request{url: first.URL + "/api", limit: 100}, func(io.Reader) error { return nil }); err != nil {
		t.Errorf("a redirect without a key must be followed: %v", err)
	}
}

// TestPlainHTTPIsRefused checks that only HTTPS, or this machine, is
// downloaded from.
func TestPlainHTTPIsRefused(t *testing.T) {
	f, _ := fakeFetcher(func(*http.Request) (*http.Response, error) {
		t.Error("no request must be sent")
		return answer(http.StatusOK, nil, ""), nil
	})
	for _, address := range []string{"http://nvd.example/api", "ftp://nvd.example/api", "file:///etc/hosts"} {
		if err := f.get(t.Context(), request{url: address, limit: 100}, func(io.Reader) error { return nil }); err == nil {
			t.Errorf("%s: want a refusal", address)
		}
	}
}

// TestBrokenBodyIsRetried checks that a body cut short is fetched again.
func TestBrokenBodyIsRetried(t *testing.T) {
	calls := 0
	f, _ := fakeFetcher(func(*http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(io.MultiReader(strings.NewReader("par"), failingReader{}))}, nil
		}
		return answer(http.StatusOK, nil, "whole"), nil
	})
	var body string
	if err := f.get(t.Context(), request{url: "https://nvd.example/api", limit: 100}, readAll(&body)); err != nil {
		t.Fatal(err)
	}
	if body != "whole" || calls != 2 {
		t.Errorf("body %q after %d calls, want the whole body on the second", body, calls)
	}
}

// failingReader always fails, like a connection that drops.
type failingReader struct{}

// Read implements io.Reader.
func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset by peer") }
