package vuln

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// This file checks that the one way this package uses the real network,
// the download of an update, asks the guard that keeps the tests off it
// (internal/realnet). Nothing here leaves this machine: each request is
// stopped before a connection is opened, which is what the tests prove.

// notThisMachine lists addresses a test must never download from, by
// address and by name. The addresses are reserved for documentation or
// private, and the names end in a reserved word, so none is anybody's
// server.
var notThisMachine = []string{
	"https://192.0.2.7/api",               // reserved for documentation
	"https://192.168.1.5:8443/api",        // private
	"https://[2001:db8::5]/api",           // public, reserved for documentation
	"https://services.example.test/rest",  // a name
	"https://localhost.example.test/rest", // a name that only begins like localhost
}

// stoppedBy runs call and returns the message it was stopped with, or ""
// when it returned.
func stoppedBy(call func()) (message string) {
	defer func() {
		if stopped := recover(); stopped != nil {
			message, _ = stopped.(string)
		}
	}()
	call()
	return ""
}

// noWait stands in for a fetcher's waits.
func noWait(context.Context, time.Duration) error { return nil }

// discard is a handler that reads nothing.
func discard(io.Reader) error { return nil }

// TestADownloadIsGuarded takes a fetcher as a real update makes it, with no
// client of a test's own, and checks that a download from anywhere but
// this machine stops the program with a message that names the way out. A
// test that forgot to name its own server therefore cannot download from a
// real one.
func TestADownloadIsGuarded(t *testing.T) {
	real := newFetcher(nil, "")
	real.sleep = noWait
	for _, address := range notThisMachine {
		message := stoppedBy(func() { _ = real.get(t.Context(), request{url: address, limit: 1}, discard) })
		if !strings.Contains(message, downloadWay) {
			t.Errorf("a download from %s was not stopped by the guard (it said %q)", address, message)
		}
	}
}

// TestAClientOfTheCallersIsGuardedToo gives the fetcher a client the way
// Options.HTTPClient does, and checks that its transport is never reached
// for an address that is not this machine's: the guard is asked first,
// whatever sends the request.
func TestAClientOfTheCallersIsGuardedToo(t *testing.T) {
	reached := false
	theirs := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		reached = true
		return answer(http.StatusOK, nil, ""), nil
	})}
	f := newFetcher(theirs, "")
	f.sleep = noWait
	for _, address := range notThisMachine {
		message := stoppedBy(func() { _ = f.get(t.Context(), request{url: address, limit: 1}, discard) })
		if !strings.Contains(message, downloadWay) {
			t.Errorf("a download from %s through the caller's client was not stopped by the guard (it said %q)", address, message)
		}
	}
	if reached {
		t.Error("the caller's transport was handed a request the guard should have stopped")
	}
	// A request to this machine reaches it.
	if err := f.get(t.Context(), request{url: "https://127.0.0.1/api", limit: 1}, discard); err != nil || !reached {
		t.Errorf("a download from this machine did not reach the caller's transport (reached %t, error %v)", reached, err)
	}
}

// TestARedirectAwayFromThisMachineIsGuarded checks the second request of a
// download: a server on this machine that sends the fetcher elsewhere does
// not get a test onto the real network.
func TestARedirectAwayFromThisMachineIsGuarded(t *testing.T) {
	const elsewhere = "https://192.0.2.7/elsewhere"
	here := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere, http.StatusFound)
	}))
	defer here.Close()
	real := newFetcher(nil, "")
	real.sleep = noWait
	message := stoppedBy(func() { _ = real.get(t.Context(), request{url: here.URL + "/api", limit: 1}, discard) })
	if !strings.Contains(message, downloadWay) || !strings.Contains(message, "192.0.2.7") {
		t.Errorf("a redirect to %s was not stopped by the guard (it said %q)", elsewhere, message)
	}
}

// TestAnUpdateIsGuarded runs a whole update whose sources are not on this
// machine, as a test would that named the wrong ones, and checks that it
// is stopped at its first download and builds nothing.
func TestAnUpdateIsGuarded(t *testing.T) {
	dir := t.TempDir()
	elsewhere := Endpoints{NVD: "https://nvd.example.test/api", KEV: "https://kev.example.test/list", EPSS: "https://epss.example.test/scores"}
	message := stoppedBy(func() {
		_, _ = Update(t.Context(), Options{Dir: dir, Products: testProducts(), Endpoints: elsewhere})
	})
	if !strings.Contains(message, downloadWay) {
		t.Errorf("an update from servers that are not this machine's was not stopped by the guard (it said %q)", message)
	}
	if _, err := ReadManifest(dir); err == nil {
		t.Error("the stopped update left an index")
	}
}
