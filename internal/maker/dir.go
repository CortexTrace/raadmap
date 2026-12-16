package maker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DirEnv names the environment variable that gives the directory of the
// local copy, in place of the default.
const DirEnv = "RAADMAP_VENDOR_DIR"

// Ages that matter for a local copy.
const (
	// MinRefreshAge is how old a copy must be before an update downloads
	// the listings again without being forced. The IEEE states no limit;
	// a day is a courteous floor for files that change a little each day.
	MinRefreshAge = 24 * time.Hour
	// StaleAfter is the age past which a copy is reported as old. The
	// IEEE keeps assigning new blocks, so an old copy leaves the newest
	// equipment without a name.
	StaleAfter = 90 * 24 * time.Hour
)

// Notes for the vendor column of a report when no vendor can be given.
const (
	// MissingNote says how to fetch the registry when there is no copy.
	MissingNote = `not looked up: download the IEEE registry with "raadmap vendor update"`
	// DamagedNote says what to do when the copy cannot be read.
	DamagedNote = `not looked up: the local copy of the IEEE registry cannot be read; replace it with "raadmap vendor update -force"`
)

// defaultDirParts are the folders under the user's cache directory that
// hold the copy.
var defaultDirParts = []string{"raadmap", "vendor"}

// DefaultDir returns the directory of the local copy used when none is
// given: the value of DirEnv when set, otherwise a folder in the user's
// cache directory. The copy is downloaded data that can always be fetched
// again, which is what a cache directory is for.
func DefaultDir() (string, error) {
	if dir := os.Getenv(DirEnv); dir != "" {
		return dir, nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no default directory for the IEEE registry (%w); name one with -dir or %s", err, DirEnv)
	}
	return filepath.Join(append([]string{cache}, defaultDirParts...)...), nil
}

// loadDefault reads the copy in the default directory once for the life
// of the program. A scan looks up many addresses; the file is read for the
// first and kept for the rest.
var loadDefault = sync.OnceValues(readDefault)

// readDefault reads the copy in the default directory.
func readDefault() (*Table, error) {
	dir, err := DefaultDir()
	if err != nil {
		return nil, err
	}
	return Load(dir)
}

// Default returns the local copy in the default directory. The error is
// ErrNoCopy when the registry has not been downloaded. The copy is read
// once; a program that runs "vendor update" and then looks addresses up in
// the same run should Load the directory itself.
func Default() (*Table, error) {
	return loadDefault()
}

// Lookup names the maker of a hardware address from the local copy in the
// default directory and says what kind of address it is. This is the
// function local network discovery calls:
//
//	vendor.Lookup(hardwareAddress string) (vendor string, kind string)
//
// kind is output.AddressUniversal or output.AddressLocal, and is given
// whether or not the registry has been downloaded. vendor is empty for a
// local address, for a block the registry does not list, and when there is
// no local copy; Note then says why. Lookup never uses the network.
func Lookup(hardwareAddress string) (vendor string, kind string) {
	table, _ := Default()
	return table.Lookup(hardwareAddress)
}

// Note returns what a report should say in place of a vendor when the
// local copy cannot answer: how to download the registry when there is
// none, or how to replace a copy that cannot be read. It is empty when
// the copy is in place, and then an empty vendor means only that the
// registry does not list the address's block.
func Note() string {
	_, err := Default()
	return noteFor(err)
}

// noteFor words the note for the error loading a copy gave.
func noteFor(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNoCopy):
		return MissingNote
	default:
		return DamagedNote
	}
}
