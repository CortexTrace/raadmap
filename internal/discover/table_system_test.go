//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package discover

import (
	"context"
	"testing"
)

// TestSystemTableIsReadable reads this machine's own neighbour table. That
// sends nothing: it asks the kernel for what it already holds.
func TestSystemTableIsReadable(t *testing.T) {
	if !TableSupported() {
		t.Fatal("this system is built with a neighbour table reader, yet says it has none")
	}
	entries, unread, err := systemTable(context.Background())
	if err != nil {
		t.Fatalf("this machine's neighbour table could not be read: %v", err)
	}
	if unread != 0 {
		t.Errorf("%d row(s) of this machine's own neighbour table could not be read", unread)
	}
	for _, e := range entries {
		if !e.Addr.IsValid() || e.Addr.IsMulticast() {
			t.Errorf("an entry that is no device: %+v", e.Addr)
		}
	}
}
