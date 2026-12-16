package maker

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
	"https://192.0.2.7/oui.csv",              // reserved for documentation
	"https://192.168.1.5:8443/oui.csv",       // private
	"https://[2001:db8::5]/oui.csv",          // public, reserved for documentation
	"https://registry.example.test/oui.csv",  // a name
	"https://localhost.example.test/oui.csv", // a name that only begins like localhost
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

// discard is a handler that reads nothing.
func discard(io.Reader) error { return nil }

// scriptedTransport answers every request itself and records that it was
// asked: a transport that opens no connection.
type scriptedTransport struct {
	// reached reports that a request was handed to it.
	reached bool
}

// RoundTrip implements http.RoundTripper.
func (s *scriptedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	s.reached = true
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
}

// TestADownloadIsGuarded takes a downloader as a real update makes it,
// with no client of a test's own, and checks that a download from anywhere
// but this machine stops the program with a message that names the way
// out. A test that forgot to name its own server therefore cannot download
// from the IEEE's.
func TestADownloadIsGuarded(t *testing.T) {
	real := newDownloader(nil, "")
	real.sleep = (&noWait{}).sleep
	for _, address := range notThisMachine {
		message := stoppedBy(func() { _ = real.get(context.Background(), address, discard) })
		if !strings.Contains(message, downloadWay) {
			t.Errorf("a download from %s was not stopped by the guard (it said %q)", address, message)
		}
	}
}

// TestAClientOfTheCallersIsGuardedToo gives the downloader a client the
// way Options.Client does, and checks that its transport is never reached
// for an address that is not this machine's: the guard is asked first,
// whatever sends the request.
func TestAClientOfTheCallersIsGuardedToo(t *testing.T) {
	theirs := &scriptedTransport{}
	d := newDownloader(&http.Client{Transport: theirs}, "")
	d.sleep = (&noWait{}).sleep
	for _, address := range notThisMachine {
		message := stoppedBy(func() { _ = d.get(context.Background(), address, discard) })
		if !strings.Contains(message, downloadWay) {
			t.Errorf("a download from %s through the caller's client was not stopped by the guard (it said %q)", address, message)
		}
	}
	if theirs.reached {
		t.Error("the caller's transport was handed a request the guard should have stopped")
	}
	// A request to this machine reaches it.
	if err := d.get(context.Background(), "https://127.0.0.1/oui.csv", discard); err != nil || !theirs.reached {
		t.Errorf("a download from this machine did not reach the caller's transport (reached %t, error %v)", theirs.reached, err)
	}
}

// TestARedirectAwayFromThisMachineIsGuarded checks the second request of a
// download: a server on this machine that sends the downloader elsewhere
// does not get a test onto the real network.
func TestARedirectAwayFromThisMachineIsGuarded(t *testing.T) {
	const elsewhere = "https://192.0.2.7/elsewhere.csv"
	here := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere, http.StatusFound)
	}))
	defer here.Close()
	real := newDownloader(nil, "")
	real.sleep = (&noWait{}).sleep
	message := stoppedBy(func() { _ = real.get(context.Background(), here.URL+"/oui.csv", discard) })
	if !strings.Contains(message, downloadWay) || !strings.Contains(message, "192.0.2.7") {
		t.Errorf("a redirect to %s was not stopped by the guard (it said %q)", elsewhere, message)
	}
}

// TestAnUpdateIsGuarded runs a whole update whose listing is not on this
// machine, as a test would that named the wrong one, and checks that it is
// stopped at its first download and leaves no copy.
func TestAnUpdateIsGuarded(t *testing.T) {
	dir := t.TempDir()
	elsewhere := testLarge
	elsewhere.URL = "https://registry.example.test/oui.csv"
	message := stoppedBy(func() {
		_, _ = Update(context.Background(), Options{Dir: dir, Registries: []Registry{elsewhere}, sleep: (&noWait{}).sleep})
	})
	if !strings.Contains(message, downloadWay) {
		t.Errorf("an update from a server that is not this machine's was not stopped by the guard (it said %q)", message)
	}
	if _, err := Load(dir); err == nil {
		t.Error("the stopped update left a copy")
	}
}
