package vuln

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// SchemaVersion is the layout of the index on disk. An index written with
// another number is refused, and the next update replaces it. Layout 2
// added the edition and build limits of each statement (Criterion.Only).
const SchemaVersion = 2

// Files and folders inside the index directory.
const (
	// currentFile names the live generation folder.
	currentFile = "CURRENT"
	// manifestFile and dataFile are the two files of a generation.
	manifestFile = "manifest.json"
	dataFile     = "index.json"
	// generationPrefix starts every generation folder's name.
	generationPrefix = "gen-"
)

// Read limits, so a damaged or hostile index directory cannot exhaust
// memory.
const (
	// maxPointerBytes bounds the CURRENT file.
	maxPointerBytes = 256
	// maxManifestBytes bounds a manifest.
	maxManifestBytes = 4 << 20
	// maxDataBytes bounds a generation's data file.
	maxDataBytes = 1 << 30
)

// Source names, as they appear in a manifest.
const (
	SourceNVD  = "nvd"
	SourceKEV  = "kev"
	SourceEPSS = "epss"
)

// ErrNoIndex is returned when the directory holds no finished index.
var ErrNoIndex = errors.New("no vulnerability index here yet; run \"raadmap vuln update\" first")

// generationName is the shape of a generation folder's name: the build time
// in UTC, and a counter if two were built in the same second.
var generationName = regexp.MustCompile(`^gen-[0-9]{8}T[0-9]{6}Z(-[0-9]{1,4})?$`)

// Manifest describes one finished index: when it was built, from what, and
// what it covers.
type Manifest struct {
	// Schema is SchemaVersion at the time of writing.
	Schema int `json:"schema"`
	// Built is when the index was finished.
	Built time.Time `json:"built"`
	// Sources lists what was downloaded.
	Sources []SourceInfo `json:"sources"`
	// Products lists the product identifiers ("part:vendor:product") the
	// index was built for. A product that is not listed was never asked
	// about, which is different from having no vulnerabilities.
	Products []string `json:"products"`
	// Vulnerabilities is the number of distinct records held.
	Vulnerabilities int `json:"vulnerabilities"`
	// DataBytes and DataSHA256 describe the data file, so a damaged or
	// half-copied index is noticed when it is opened.
	DataBytes  int64  `json:"data_bytes"`
	DataSHA256 string `json:"data_sha256"`
}

// SourceInfo records one download.
type SourceInfo struct {
	// Name is SourceNVD, SourceKEV or SourceEPSS.
	Name string `json:"name"`
	// URL is where the data came from.
	URL string `json:"url"`
	// Fetched is when the download finished.
	Fetched time.Time `json:"fetched"`
	// Records is how many records the source supplied.
	Records int `json:"records"`
	// Detail is the source's own statement of its version or date.
	Detail string `json:"detail,omitempty"`
}

// record is what the index keeps about one vulnerability.
type record struct {
	// Published is the publication date, YYYY-MM-DD.
	Published string `json:"published,omitempty"`
	// Severity is the published band in lower case.
	Severity string `json:"severity,omitempty"`
	// Score is the published base score.
	Score float64 `json:"score,omitempty"`
	// Exploited reports that the vulnerability is in the catalogue of
	// known exploited vulnerabilities.
	Exploited bool `json:"known_exploited,omitempty"`
	// Likelihood is the published probability of exploitation.
	Likelihood float64 `json:"likelihood,omitempty"`
	// Summary is the first sentence of the published description.
	Summary string `json:"summary,omitempty"`
}

// applicability ties one vulnerability to one product: the statements of
// which releases it affects.
type applicability struct {
	// ID is the vulnerability's identifier.
	ID string `json:"id"`
	// Criteria are the published statements for this product.
	Criteria []Criterion `json:"criteria"`
}

// data is the layout of a generation's data file.
type data struct {
	// Schema is SchemaVersion at the time of writing.
	Schema int `json:"schema"`
	// Records holds every vulnerability by identifier.
	Records map[string]record `json:"records"`
	// Products holds, for each product identifier, the vulnerabilities
	// with a statement about it.
	Products map[string][]applicability `json:"products"`
}

// Index is an opened index. It is read into memory once and is safe for
// use from several goroutines.
type Index struct {
	// Manifest describes the index.
	Manifest Manifest
	// data holds the records.
	data data
	// covered is the set of product identifiers in Manifest.Products.
	covered map[string]bool
}

// openAttempts is how many times Open and ReadManifest follow the pointer
// to the live generation. An update that finishes while the index is being
// opened replaces the generation the pointer named a moment ago; reading
// the pointer again finds the new one.
const openAttempts = 3

// errGenerationGone marks a generation folder that the pointer names but
// that is not there (any more).
var errGenerationGone = errors.New("the generation the index points to is missing")

// Open loads the finished index in dir. It returns ErrNoIndex when no
// update has completed there. It is safe to call while an update runs: it
// reads either the index that was in place or the new one, never a mixture.
func Open(dir string) (*Index, error) {
	return followPointer(dir, openGeneration)
}

// followPointer reads which generation is live and hands its folder to
// load, again from the pointer when that generation has just been replaced.
func followPointer[T any](dir string, load func(dir, generationDir string) (T, error)) (T, error) {
	var zero T
	for attempt := 1; ; attempt++ {
		generation, err := currentGeneration(dir)
		if err != nil {
			return zero, err
		}
		loaded, err := load(dir, filepath.Join(dir, generation))
		if err == nil {
			return loaded, nil
		}
		if !errors.Is(err, errGenerationGone) {
			return zero, err
		}
		if attempt == openAttempts {
			return zero, fmt.Errorf("vulnerability index in %s is damaged (%s names a generation that is not there); run \"raadmap vuln update -force\"", dir, currentFile)
		}
	}
}

// openGeneration loads one generation folder into memory.
func openGeneration(dir, generationDir string) (*Index, error) {
	manifest, err := readManifest(generationDir)
	if err != nil {
		return nil, err
	}
	raw, err := readBounded(filepath.Join(generationDir, dataFile), maxDataBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errGenerationGone
	}
	if err != nil {
		return nil, fmt.Errorf("vulnerability index: %w", err)
	}
	if sum := sha256.Sum256(raw); int64(len(raw)) != manifest.DataBytes || hex.EncodeToString(sum[:]) != manifest.DataSHA256 {
		return nil, fmt.Errorf("vulnerability index in %s is damaged (its data does not match its manifest); run \"raadmap vuln update -force\"", dir)
	}
	ix := &Index{Manifest: manifest, covered: map[string]bool{}}
	if err := json.Unmarshal(raw, &ix.data); err != nil {
		return nil, fmt.Errorf("vulnerability index: %w", err)
	}
	for _, id := range manifest.Products {
		ix.covered[id] = true
	}
	ix.data.clean()
	return ix, nil
}

// clean makes loaded records safe to report whatever the file held: a
// record with a malformed identifier is dropped, text is stripped of
// control characters and bounded, and numbers are kept inside their
// published ranges. An update writes clean records; this guards against
// an index that was copied from elsewhere or edited.
func (d *data) clean() {
	for id, r := range d.Records {
		if !vulnerabilityID.MatchString(id) {
			delete(d.Records, id)
			continue
		}
		r.Summary = cleanText(r.Summary, maxSummaryRunes)
		r.Severity = severityBand(r.Severity)
		r.Published = dateOnly(r.Published)
		r.Score = clamp(r.Score, 0, maxScore)
		r.Likelihood = clamp(r.Likelihood, 0, 1)
		d.Records[id] = r
	}
	for product, list := range d.Products {
		kept := list[:0]
		for _, app := range list {
			if _, ok := d.Records[app.ID]; ok {
				kept = append(kept, app)
			}
		}
		d.Products[product] = kept
	}
}

// maxScore is the top of the published base score scale.
const maxScore = 10

// clamp returns v held inside low and high; a value that is not a number
// becomes low.
func clamp(v, low, high float64) float64 {
	switch {
	case v != v, v < low:
		return low
	case v > high:
		return high
	}
	return v
}

// ReadManifest returns the manifest of the finished index in dir without
// loading its data. It returns ErrNoIndex when there is none.
func ReadManifest(dir string) (Manifest, error) {
	return followPointer(dir, func(_, generationDir string) (Manifest, error) {
		return readManifest(generationDir)
	})
}

// currentGeneration reads which generation folder is live.
func currentGeneration(dir string) (string, error) {
	raw, err := readBounded(filepath.Join(dir, currentFile), maxPointerBytes)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNoIndex
	}
	if err != nil {
		return "", fmt.Errorf("vulnerability index: %w", err)
	}
	name := strings.TrimSpace(string(raw))
	if !generationName.MatchString(name) {
		return "", fmt.Errorf("vulnerability index in %s is damaged (%s does not name a generation); run \"raadmap vuln update -force\"", dir, currentFile)
	}
	return name, nil
}

// readManifest loads and checks one generation's manifest. It returns
// errGenerationGone when the generation folder is not there.
func readManifest(generationDir string) (Manifest, error) {
	raw, err := readBounded(filepath.Join(generationDir, manifestFile), maxManifestBytes)
	if errors.Is(err, os.ErrNotExist) {
		return Manifest{}, errGenerationGone
	}
	if err != nil {
		return Manifest{}, fmt.Errorf("vulnerability index: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("vulnerability index manifest: %w", err)
	}
	if m.Schema != SchemaVersion {
		return Manifest{}, fmt.Errorf("vulnerability index has layout %d and this RaadMap reads layout %d; run \"raadmap vuln update -force\"", m.Schema, SchemaVersion)
	}
	return m, nil
}

// readBounded reads a whole file, refusing one larger than limit.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return raw, nil
}

// Covers reports whether the index was built for the product identifier
// ("part:vendor:product").
func (ix *Index) Covers(productID string) bool {
	return ix.covered[productID]
}

// Source returns what the manifest records about one source.
func (m Manifest) Source(name string) (SourceInfo, bool) {
	for _, s := range m.Sources {
		if s.Name == name {
			return s, true
		}
	}
	return SourceInfo{}, false
}
