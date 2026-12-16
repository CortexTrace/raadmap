package vuln

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestUpdateWritesManifest checks what a finished update records about
// itself.
func TestUpdateWritesManifest(t *testing.T) {
	ix, s, dir := buildIndex(t)
	m := ix.Manifest
	if m.Schema != SchemaVersion || m.Built.IsZero() || m.DataBytes == 0 || len(m.DataSHA256) != 64 {
		t.Errorf("manifest = %+v", m)
	}
	if want := []string{"a:apache:http_server", "a:example:nothing", "a:openbsd:openssh"}; !slices.Equal(m.Products, want) {
		t.Errorf("products = %v, want %v", m.Products, want)
	}
	nvd, _ := m.Source(SourceNVD)
	kev, _ := m.Source(SourceKEV)
	epss, _ := m.Source(SourceEPSS)
	if nvd.Records != fixtureRecords || nvd.URL != s.endpoints().NVD || nvd.Fetched.IsZero() {
		t.Errorf("nvd source = %+v", nvd)
	}
	if kev.Records != 2 || kev.Detail != "catalogue version 2099.01.02, released 2099-01-02T12:00:00.000Z" {
		t.Errorf("kev source = %+v", kev)
	}
	if epss.Records != 8 || epss.Detail != "model_version:v2099.01.01,score_date:2099-01-02T00:00:00+0000" {
		t.Errorf("epss source = %+v", epss)
	}
	if got := s.count(nvdPath + "?virtualMatchString=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh"); got != 3 {
		t.Errorf("openssh records were fetched in %d requests, want 3 pages", got)
	}
	if _, err := os.Stat(filepath.Join(dir, stagingFolder)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the staging folder must be gone after a finished update: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, lockFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the lock must be released after an update: %v", err)
	}
	read, err := ReadManifest(dir)
	if err != nil || read.DataSHA256 != m.DataSHA256 {
		t.Errorf("ReadManifest = %+v, %v", read, err)
	}
}

// TestAPIKeyGoesOnlyToTheNVD checks that the key is sent in the NVD's
// header, to the NVD only, and is written nowhere.
func TestAPIKeyGoesOnlyToTheNVD(t *testing.T) {
	const key = "made-up-key-0123456789"
	s := newSources(t)
	dir := t.TempDir()
	var events []Event
	_, err := Update(t.Context(), Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints(), APIKey: key, Progress: func(e Event) { events = append(events, e) }})
	if err != nil {
		t.Fatal(err)
	}
	for i, request := range s.requests {
		isNVD := strings.HasPrefix(request, nvdPath)
		if isNVD && s.keys[i] != key {
			t.Errorf("NVD request %s carried key %q", request, s.keys[i])
		}
		if !isNVD && s.keys[i] != "" {
			t.Errorf("request %s to another source carried the API key", request)
		}
		if strings.Contains(request, key) {
			t.Errorf("the key appears in the address %s", request)
		}
	}
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if raw, _ := os.ReadFile(path); strings.Contains(string(raw), key) {
			t.Errorf("the key was written to %s", path)
		}
		return nil
	})
	if len(events) != len(testProducts())+2 {
		t.Errorf("got %d progress events, want one per product and one per other source", len(events))
	}
}

// TestKeyIsNotInErrors checks that a failed request's error never quotes
// the key.
func TestKeyIsNotInErrors(t *testing.T) {
	const key = "made-up-key-0123456789"
	s := newSources(t)
	s.setFail(idOpenSSH.String(), http.StatusNotFound)
	_, err := Update(t.Context(), Options{Dir: t.TempDir(), Products: testProducts(), Endpoints: s.endpoints(), APIKey: key})
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), key) {
		t.Errorf("error quotes the key: %v", err)
	}
	if !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "made-up refusal") {
		t.Errorf("error should give the status and the server's explanation: %v", err)
	}
}

// TestInterruptedUpdateResumes checks that an update which fails part way
// leaves no index, keeps its finished parts, and that the next update
// downloads only what is missing.
func TestInterruptedUpdateResumes(t *testing.T) {
	s := newSources(t)
	dir := t.TempDir()
	opts := Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints()}
	s.setFail(idOpenSSH.String(), http.StatusBadRequest)
	if _, err := Update(t.Context(), opts); err == nil {
		t.Fatal("want the first update to fail")
	}
	if _, err := Open(dir); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("a failed first update must leave no index, got %v", err)
	}
	pending, ok := ReadPending(dir)
	if !ok || pending.Done != 2 || pending.Total != 3 {
		t.Fatalf("pending = %+v, %v; want 2 of 3 products kept", pending, ok)
	}
	before := s.count("apache")
	s.setFail(idOpenSSH.String(), 0)
	var resumed []string
	opts.Progress = func(e Event) {
		if e.Resumed {
			resumed = append(resumed, e.Product)
		}
	}
	if _, err := Update(t.Context(), opts); err != nil {
		t.Fatalf("second update: %v", err)
	}
	if got := s.count("apache"); got != before {
		t.Errorf("the finished product was downloaded again (%d requests, was %d)", got, before)
	}
	if want := []string{"a:apache:http_server", "a:example:nothing"}; !slices.Equal(resumed, want) {
		t.Errorf("resumed = %v, want %v", resumed, want)
	}
	ix, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(ix.Match(cpeOpenSSH, "9.6p1")); got != 4 {
		t.Errorf("resumed index matched %d, want 4", got)
	}
	if HasPending(dir) {
		t.Error("nothing should be pending after a finished update")
	}
}

// TestFailedUpdateKeepsTheOldIndex checks that an update which fails after
// an index exists leaves that index exactly as it was.
func TestFailedUpdateKeepsTheOldIndex(t *testing.T) {
	ix, s, dir := buildIndex(t)
	s.setFail(epssPath, http.StatusBadRequest)
	_, err := Update(t.Context(), Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints(), Force: true})
	if err == nil {
		t.Fatal("want the update to fail")
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("the old index must still open: %v", err)
	}
	if again.Manifest.DataSHA256 != ix.Manifest.DataSHA256 || !again.Manifest.Built.Equal(ix.Manifest.Built) {
		t.Error("the index changed although the update failed")
	}
	if generations := globGenerations(t, dir); len(generations) != 1 {
		t.Errorf("want exactly the old generation on disk, got %v", generations)
	}
}

// globGenerations lists the generation folders in dir, temporary ones
// included.
func globGenerations(t *testing.T, dir string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(dir, generationPrefix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// TestUpdateReplacesTheIndex checks that a second update leaves one
// generation, the new one.
func TestUpdateReplacesTheIndex(t *testing.T) {
	ix, s, dir := buildIndex(t)
	time.Sleep(1100 * time.Millisecond) // generation names are per second
	m, err := Update(t.Context(), Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints(), Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Built.After(ix.Manifest.Built) {
		t.Errorf("new index built %v, old %v", m.Built, ix.Manifest.Built)
	}
	if generations := globGenerations(t, dir); len(generations) != 1 {
		t.Errorf("want one generation after a replacement, got %v", generations)
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
}

// TestFreshIndexIsNotDownloadedAgain checks the two-hour rule.
func TestFreshIndexIsNotDownloadedAgain(t *testing.T) {
	ix, s, dir := buildIndex(t)
	before := len(s.requests)
	_, err := Update(t.Context(), Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints()})
	var fresh *FreshError
	if !errors.As(err, &fresh) {
		t.Fatalf("want a FreshError, got %v", err)
	}
	if !fresh.Built.Equal(ix.Manifest.Built) || !fresh.Next.Equal(ix.Manifest.Built.Add(MinUpdateInterval)) {
		t.Errorf("fresh = %+v", fresh)
	}
	if len(s.requests) != before {
		t.Errorf("a fresh index must cause no request, saw %d", len(s.requests)-before)
	}
}

// TestSourcesCanBeLeftOut checks an update without the catalogue and the
// scores.
func TestSourcesCanBeLeftOut(t *testing.T) {
	s := newSources(t)
	dir := t.TempDir()
	m, err := Update(t.Context(), Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints(), WithoutKEV: true, WithoutEPSS: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Sources) != 1 || s.count(kevPath) != 0 || s.count(epssPath) != 0 {
		t.Errorf("sources = %+v, catalogue requests %d, scores requests %d", m.Sources, s.count(kevPath), s.count(epssPath))
	}
	ix, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := ix.Match(cpeHTTPD, "2.4.49")
	if len(got) == 0 || !got[0].KnownExploited || got[0].Likelihood != 0 {
		t.Errorf("without the catalogue the NVD's own field still marks a record: %+v", got)
	}
	if first := ix.Match(cpeOpenSSH, "9.6p1")[0]; first.KnownExploited {
		t.Errorf("a record only the catalogue lists must not be marked without it: %+v", first)
	}
}

// TestSecondUpdateIsRefusedWhileOneRuns checks the lock.
func TestSecondUpdateIsRefusedWhileOneRuns(t *testing.T) {
	s := newSources(t)
	dir := t.TempDir()
	held, err := acquireLock(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints()}
	if _, err := Update(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "another update") {
		t.Fatalf("want a refusal while the lock is held, got %v", err)
	}
	if len(s.requests) != 0 {
		t.Error("a refused update must download nothing")
	}
	old := time.Now().Add(-2 * staleLockAge)
	if err := os.Chtimes(held.path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := Update(t.Context(), opts); err != nil {
		t.Fatalf("a stale lock must be taken over: %v", err)
	}
}

// TestCancelledUpdateStops checks that a cancelled context ends the update
// and leaves no index.
func TestCancelledUpdateStops(t *testing.T) {
	s := newSources(t)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Update(ctx, Options{Dir: dir, Products: testProducts(), Endpoints: s.endpoints()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrNoIndex) {
		t.Errorf("want no index, got %v", err)
	}
}

// TestUpdateRefusesBadOptions checks the checks made before any download.
func TestUpdateRefusesBadOptions(t *testing.T) {
	s := newSources(t)
	cases := map[string]Options{
		"no directory": {Products: testProducts(), Endpoints: s.endpoints()},
		"no products":  {Dir: t.TempDir(), Endpoints: s.endpoints()},
		"plain http":   {Dir: t.TempDir(), Products: testProducts(), Endpoints: Endpoints{NVD: "http://nvd.example/api", KEV: s.endpoints().KEV, EPSS: s.endpoints().EPSS}},
		"not http":     {Dir: t.TempDir(), Products: testProducts(), Endpoints: Endpoints{NVD: s.endpoints().NVD, KEV: "file:///etc/hosts", EPSS: s.endpoints().EPSS}},
	}
	for name, opts := range cases {
		if _, err := Update(t.Context(), opts); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if len(s.requests) != 0 {
		t.Errorf("bad options must cause no request, saw %v", s.requests)
	}
}

// TestStaleStagingIsDiscarded checks that parts older than StagingMaxAge,
// or kept for another product list, are not reused.
func TestStaleStagingIsDiscarded(t *testing.T) {
	now := time.Now()
	base := stagingState{Schema: SchemaVersion, Started: now.Add(-time.Hour), Products: []string{"a:x:y"}}
	want := stagingState{Schema: SchemaVersion, Started: now, Products: []string{"a:x:y"}}
	if !base.continues(want, now) {
		t.Error("an hour-old staging folder for the same products must be continued")
	}
	old := base
	old.Started = now.Add(-StagingMaxAge - time.Minute)
	other := base
	other.Products = []string{"a:x:z"}
	moved := base
	moved.Endpoints.NVD = "https://elsewhere.example/"
	schema := base
	schema.Schema = SchemaVersion + 1
	for name, state := range map[string]stagingState{"too old": old, "other products": other, "other address": moved, "other layout": schema} {
		if state.continues(want, now) {
			t.Errorf("%s: must not be continued", name)
		}
	}
}
