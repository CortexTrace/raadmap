package vuln

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/cpe"
)

// StagingMaxAge is how long the finished parts of an interrupted update
// stay usable. Older parts are discarded and downloaded again, so an index
// is never assembled from records fetched days apart.
const StagingMaxAge = 24 * time.Hour

// Files inside the staging folder.
const (
	// stagingStateFile describes the update the folder belongs to.
	stagingStateFile = "state.json"
	// stagedKEVFile and stagedEPSSFile hold the reduced catalogue and
	// scores.
	stagedKEVFile  = "kev.json"
	stagedEPSSFile = "epss.json"
	// stagedProductPrefix and stagedProductSuffix frame a product's file
	// name around its identifier.
	stagedProductPrefix = "product-"
	stagedProductSuffix = ".json"
)

// maxStateBytes bounds the staging state file.
const maxStateBytes = 4 << 20

// stagingState identifies the update a staging folder belongs to. Parts
// are reused only by an update with the same state.
type stagingState struct {
	// Schema is SchemaVersion at the time of writing.
	Schema int `json:"schema"`
	// Started is when the update began.
	Started time.Time `json:"started"`
	// Products are the product identifiers the update is for.
	Products []string `json:"products"`
	// Endpoints are the addresses the parts were downloaded from.
	Endpoints Endpoints `json:"endpoints"`
}

// staging is an update's working folder.
type staging struct {
	// dir is the folder.
	dir string
	// state identifies the update.
	state stagingState
}

// openStaging returns the staging folder to work in. It continues the
// folder an interrupted update left when that update was for the same
// products and addresses and is younger than StagingMaxAge; otherwise it
// starts an empty one.
func (u *updater) openStaging() (*staging, error) {
	dir := filepath.Join(u.opts.Dir, stagingFolder)
	want := stagingState{Schema: SchemaVersion, Started: u.now().UTC().Truncate(time.Second), Endpoints: u.opts.Endpoints}
	for _, id := range u.opts.Products {
		want.Products = append(want.Products, id.String())
	}
	var have stagingState
	if !u.opts.Force && readJSON(filepath.Join(dir, stagingStateFile), maxStateBytes, &have) == nil && have.continues(want, u.now()) {
		return &staging{dir: dir, state: have}, nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(filepath.Join(dir, stagingStateFile), want); err != nil {
		return nil, err
	}
	return &staging{dir: dir, state: want}, nil
}

// continues reports whether an update described by want may reuse the
// parts of the update described by s.
func (s stagingState) continues(want stagingState, now time.Time) bool {
	if s.Schema != want.Schema || s.Endpoints != want.Endpoints || len(s.Products) != len(want.Products) {
		return false
	}
	for i := range s.Products {
		if s.Products[i] != want.Products[i] {
			return false
		}
	}
	age := now.Sub(s.Started)
	return age >= 0 && age < StagingMaxAge
}

// productFile returns the staged file name for a product. Identifiers hold
// only lower-case letters, digits, '-', '.' and '_' between their colons,
// so the name cannot leave the folder.
func (s *staging) productFile(id cpe.ID) string {
	return stagedProductPrefix + strings.ReplaceAll(id.String(), ":", "__") + stagedProductSuffix
}

// load reads a staged part into v, reporting whether it was there and
// readable. A damaged part counts as missing and is downloaded again.
func (s *staging) load(name string, v any) bool {
	return readJSON(filepath.Join(s.dir, name), maxDataBytes, v) == nil
}

// save writes a finished part, whole or not at all.
func (s *staging) save(name string, v any) error {
	return writeJSONAtomic(filepath.Join(s.dir, name), v)
}

// Pending describes an update that was interrupted and can be continued.
type Pending struct {
	// Started is when the interrupted update began.
	Started time.Time
	// Done and Total count the products it had finished.
	Done  int
	Total int
}

// ReadPending reports the interrupted update whose parts are waiting in
// dir, if there is one. The second result is false when there is none.
func ReadPending(dir string) (Pending, bool) {
	folder := filepath.Join(dir, stagingFolder)
	var state stagingState
	if err := readJSON(filepath.Join(folder, stagingStateFile), maxStateBytes, &state); err != nil {
		return Pending{}, false
	}
	entries, err := os.ReadDir(folder)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Pending{}, false
	}
	done := 0
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, stagedProductPrefix) && strings.HasSuffix(name, stagedProductSuffix) {
			done++
		}
	}
	return Pending{Started: state.Started, Done: done, Total: len(state.Products)}, true
}

// HasPending reports whether an interrupted update's parts are waiting in
// dir.
func HasPending(dir string) bool {
	_, ok := ReadPending(dir)
	return ok
}
