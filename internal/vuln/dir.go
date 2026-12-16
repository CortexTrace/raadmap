package vuln

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Environment variables the vulnerability commands read.
const (
	// DirEnv names the index directory, in place of the default.
	DirEnv = "RAADMAP_VULN_DIR"
	// APIKeyEnv holds an optional NVD API key for updates.
	APIKeyEnv = "NVD_API_KEY"
)

// StaleAfter is the age past which an index is reported as out of date.
// New vulnerabilities are published every day.
const StaleAfter = 7 * 24 * time.Hour

// defaultDirParts name the folder of the index under the user's cache
// directory.
var defaultDirParts = []string{"raadmap", "vuln"}

// DefaultDir returns the index directory used when none is given: the
// value of DirEnv when set, otherwise a folder in the user's cache
// directory. The index is downloaded data that can always be fetched
// again, which is what a cache directory is for.
//
// It is the one place an index is kept: an update builds it there, and a
// scan, "vuln status" and "vuln lookup" read it from there and from nowhere
// else.
func DefaultDir() (string, error) {
	if dir := os.Getenv(DirEnv); dir != "" {
		return dir, nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no default index directory (%w); name one with -dir or %s", err, DirEnv)
	}
	return filepath.Join(append([]string{cache}, defaultDirParts...)...), nil
}

// Stale reports whether the index is older than StaleAfter at now.
func (m Manifest) Stale(now time.Time) bool {
	return now.Sub(m.Built) > StaleAfter
}
