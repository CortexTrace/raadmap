package output

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEchoPathErrorEchoesThePathAndKeepsTheError checks that a path inside a
// system error is repeated through EchoQuoted and that callers can still
// tell what the error was.
func TestEchoPathErrorEchoesThePathAndKeepsTheError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), `a\b`)
	_, err := os.Open(missing)
	echoed := EchoPathError(err)
	if !strings.Contains(echoed.Error(), EchoQuoted(missing)) {
		t.Errorf("the path is not echoed: %s", echoed)
	}
	if !errors.Is(echoed, fs.ErrNotExist) {
		t.Errorf("errors.Is no longer reaches the system's error: %v", echoed)
	}
	var pathErr *fs.PathError
	if !errors.As(echoed, &pathErr) || pathErr.Path != missing {
		t.Errorf("errors.As no longer reaches the path error: %v", echoed)
	}
	plain := errors.New("no path here")
	if EchoPathError(plain) != plain {
		t.Errorf("an error that names no path was changed")
	}
}
