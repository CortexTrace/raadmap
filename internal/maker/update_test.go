package maker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// listingServer stands in for the IEEE's server on this machine. It
// serves the four fixture listings and records what it was asked.
type listingServer struct {
	*httptest.Server
	// requests counts the requests received.
	requests atomic.Int32
	// userAgents holds the User-Agent of each request.
	userAgents chan string
	// handler, when set, answers in place of the fixtures.
	handler http.HandlerFunc
}

// newListingServer starts the stand-in server.
func newListingServer(t *testing.T) *listingServer {
	t.Helper()
	server := &listingServer{userAgents: make(chan string, 64)}
	listings := map[string]string{"/large.csv": largeListing, "/medium.csv": mediumListing, "/small.csv": smallListing, "/older.csv": olderListing}
	server.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.requests.Add(1)
		server.userAgents <- r.Header.Get("User-Agent")
		if server.handler != nil {
			server.handler(w, r)
			return
		}
		text, ok := listings[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/csv")
		w.Write([]byte(text))
	}))
	t.Cleanup(server.Close)
	return server
}

// registries returns the four registries with the stand-in's addresses.
func (s *listingServer) registries() []Registry {
	large, medium, small, older := testLarge, testMedium, testSmall, testOlder
	large.URL, medium.URL, small.URL, older.URL = s.URL+"/large.csv", s.URL+"/medium.csv", s.URL+"/small.csv", s.URL+"/older.csv"
	return []Registry{large, medium, small, older}
}

// noWait replaces an update's waits and records them.
type noWait struct {
	waits []time.Duration
}

// sleep records the wait and returns at once.
func (n *noWait) sleep(ctx context.Context, d time.Duration) error {
	n.waits = append(n.waits, d)
	return ctx.Err()
}

func TestUpdateDownloadsEveryListingAndSavesTheCopy(t *testing.T) {
	server := newListingServer(t)
	dir := filepath.Join(t.TempDir(), "made", "by", "update")
	waits := &noWait{}
	var events []Event
	table, err := Update(context.Background(), Options{
		Dir: dir, Registries: server.registries(), Now: func() time.Time { return fixtureTime },
		Progress: func(e Event) { events = append(events, e) }, sleep: waits.sleep,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := server.requests.Load(); got != 4 {
		t.Errorf("%d requests; want one for each of the four listings", got)
	}
	if len(events) != 4 || events[0] != (Event{Registry: "MA-L", Blocks: 7}) || events[3] != (Event{Registry: "IAB", Blocks: 1}) {
		t.Errorf("progress events: %+v", events)
	}
	if len(waits.waits) != 3 || waits.waits[0] != pauseBetweenListings {
		t.Errorf("waits between listings: %v; want three of %s", waits.waits, pauseBetweenListings)
	}
	if agent := <-server.userAgents; agent != DefaultUserAgent {
		t.Errorf("User-Agent %q; want %q", agent, DefaultUserAgent)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, copy := range []*Table{table, loaded} {
		if vendor, _ := copy.Lookup("70:b3:d5:a0:10:01"); vendor != "Small Block Studio" {
			t.Errorf("after the update the small block is named %q", vendor)
		}
		if !copy.Fetched().Equal(fixtureTime) || copy.Blocks() != 8 {
			t.Errorf("copy downloaded at %v with %d blocks", copy.Fetched(), copy.Blocks())
		}
	}
}

func TestUpdateLeavesAYoungCopyAlone(t *testing.T) {
	server := newListingServer(t)
	dir := t.TempDir()
	opts := Options{Dir: dir, Registries: server.registries(), Now: func() time.Time { return fixtureTime }, sleep: (&noWait{}).sleep}
	if _, err := Update(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	opts.Now = func() time.Time { return fixtureTime.Add(MinRefreshAge - time.Minute) }
	_, err := Update(context.Background(), opts)
	var fresh *FreshError
	if !errors.As(err, &fresh) || !fresh.Fetched.Equal(fixtureTime) || !fresh.Next.Equal(fixtureTime.Add(MinRefreshAge)) {
		t.Fatalf("a second update within a day gave %v; want a FreshError", err)
	}
	if got := server.requests.Load(); got != 4 {
		t.Errorf("%d requests; the second update should have sent none", got)
	}
	opts.Force = true
	if _, err := Update(context.Background(), opts); err != nil {
		t.Fatalf("a forced update: %v", err)
	}
	opts.Force = false
	opts.Now = func() time.Time { return fixtureTime.Add(2 * MinRefreshAge) }
	if _, err := Update(context.Background(), opts); err != nil {
		t.Fatalf("an update after a day: %v", err)
	}
	if got := server.requests.Load(); got != 12 {
		t.Errorf("%d requests; want 12 after one refused and three full updates", got)
	}
}

func TestAFailedUpdateLeavesTheCopyInPlace(t *testing.T) {
	server := newListingServer(t)
	dir := t.TempDir()
	opts := Options{Dir: dir, Registries: server.registries(), Now: func() time.Time { return fixtureTime }, sleep: (&noWait{}).sleep, Force: true}
	if _, err := Update(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, CopyFile))
	if err != nil {
		t.Fatal(err)
	}
	failures := map[string]http.HandlerFunc{
		"not found": func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
		"a web page in place of a listing": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("<html><body>Please enable JavaScript</body></html>"))
		},
		"the last listing missing": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/older.csv" {
				http.Error(w, "gone", http.StatusGone)
				return
			}
			w.Write([]byte(strings.ReplaceAll(largeListing, "Example Maker Ltd", "Replaced Maker")))
		},
	}
	for name, handler := range failures {
		server.handler = handler
		if _, err := Update(context.Background(), opts); err == nil {
			t.Errorf("%s: the update reported success", name)
		}
		after, err := os.ReadFile(filepath.Join(dir, CopyFile))
		if err != nil || string(after) != string(before) {
			t.Errorf("%s: the copy in place was changed (%v)", name, err)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 1 {
			t.Errorf("%s: the failed update left files behind: %v", name, entries)
		}
	}
}

func TestUpdateTriesAgainWhenTheServerIsBusy(t *testing.T) {
	server := newListingServer(t)
	var busy atomic.Int32
	busy.Store(2)
	server.handler = func(w http.ResponseWriter, r *http.Request) {
		if busy.Add(-1) >= 0 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte(mediumListing))
	}
	waits := &noWait{}
	medium := testMedium
	medium.URL = server.URL + "/medium.csv"
	table, err := Update(context.Background(), Options{Dir: t.TempDir(), Registries: []Registry{medium}, sleep: waits.sleep})
	if err != nil {
		t.Fatal(err)
	}
	if table.Blocks() != 1 || server.requests.Load() != 3 {
		t.Errorf("%d blocks after %d requests; want 1 after 3", table.Blocks(), server.requests.Load())
	}
	if len(waits.waits) != 2 || waits.waits[0] != firstRetryWait || waits.waits[1] != 2*firstRetryWait {
		t.Errorf("waits before retries: %v", waits.waits)
	}

	busy.Store(maxAttempts + 1)
	server.requests.Store(0)
	if _, err := Update(context.Background(), Options{Dir: t.TempDir(), Registries: []Registry{medium}, sleep: waits.sleep}); err == nil || !strings.Contains(err.Error(), "gave up after 3 attempts") {
		t.Errorf("a server that stays busy: %v; want the update to give up", err)
	}
	if got := server.requests.Load(); got != maxAttempts {
		t.Errorf("%d requests to a busy server; want %d", got, maxAttempts)
	}
}

func TestUpdateBoundsAListingsSize(t *testing.T) {
	server := newListingServer(t)
	large := testLarge
	large.URL = server.URL + "/large.csv"
	opts := Options{Dir: t.TempDir(), Registries: []Registry{large}, sleep: (&noWait{}).sleep, maxBytes: int64(len(largeListing))}
	if _, err := Update(context.Background(), opts); err != nil {
		t.Fatalf("a listing exactly at the bound: %v", err)
	}
	opts.Force, opts.maxBytes = true, int64(len(largeListing)-1)
	if _, err := Update(context.Background(), opts); !errors.Is(err, errTooLarge) {
		t.Errorf("a listing one byte past the bound: %v; want errTooLarge", err)
	}
}

func TestUpdateStopsWhenInterrupted(t *testing.T) {
	server := newListingServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	server.handler = func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}
	dir := t.TempDir()
	_, err := Update(ctx, Options{Dir: dir, Registries: server.registries(), sleep: (&noWait{}).sleep})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error %v; want context.Canceled", err)
	}
	if _, err := Load(dir); !errors.Is(err, ErrNoCopy) {
		t.Errorf("an interrupted update left a copy: %v", err)
	}
}

func TestDownloadsMustUseHTTPS(t *testing.T) {
	refused := []string{"http://standards-oui.ieee.org/oui/oui.csv", "http://192.0.2.1/oui.csv", "ftp://standards-oui.ieee.org/oui.csv", "file:///etc/passwd"}
	for _, address := range refused {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if checkEndpoint(u) == nil {
			t.Errorf("%s was accepted", address)
		}
		large := testLarge
		large.URL = address
		if _, err := Update(context.Background(), Options{Dir: t.TempDir(), Registries: []Registry{large}}); err == nil || !strings.Contains(err.Error(), "must use HTTPS") {
			t.Errorf("an update from %s: %v; want a refusal", address, err)
		}
	}
	for _, address := range []string{"https://standards-oui.ieee.org/oui/oui.csv", "http://127.0.0.1:8080/oui.csv", "http://localhost/oui.csv", "http://[::1]:9/oui.csv"} {
		u, _ := url.Parse(address)
		if err := checkEndpoint(u); err != nil {
			t.Errorf("%s was refused: %v", address, err)
		}
	}
}

func TestARedirectAwayFromHTTPSIsRefused(t *testing.T) {
	server := newListingServer(t)
	server.handler = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://192.0.2.1/elsewhere.csv", http.StatusFound)
	}
	large := testLarge
	large.URL = server.URL + "/large.csv"
	_, err := Update(context.Background(), Options{Dir: t.TempDir(), Registries: []Registry{large}, sleep: (&noWait{}).sleep})
	if err == nil || !strings.Contains(err.Error(), "must use HTTPS") {
		t.Errorf("error %v; want the redirect refused", err)
	}
	if got := server.requests.Load(); got != 1 {
		t.Errorf("%d requests; a refused redirect should not be tried again", got)
	}
}

func TestUpdateNeedsADirectory(t *testing.T) {
	if _, err := Update(context.Background(), Options{}); err == nil {
		t.Error("an update with no directory reported success")
	}
}
