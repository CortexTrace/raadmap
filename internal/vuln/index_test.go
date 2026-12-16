package vuln

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestOpenWithoutIndex checks the answer for a directory no update has
// finished in.
func TestOpenWithoutIndex(t *testing.T) {
	if _, err := Open(t.TempDir()); !errors.Is(err, ErrNoIndex) {
		t.Errorf("Open of an empty directory = %v, want ErrNoIndex", err)
	}
	if _, err := ReadManifest(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, ErrNoIndex) {
		t.Errorf("ReadManifest of a missing directory = %v, want ErrNoIndex", err)
	}
}

// TestOpenRefusesDamagedIndex checks that a changed data file, a pointer
// that names something else and another layout are each refused.
func TestOpenRefusesDamagedIndex(t *testing.T) {
	_, _, dir := buildIndex(t)
	generation, err := currentGeneration(dir)
	if err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(dir, generation, dataFile)
	good, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(dataPath, good[:len(good)/2], filePerm); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("a cut data file must be refused as damaged, got %v", err)
	}
	if err := os.WriteFile(dataPath, good, filePerm); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("the restored index must open: %v", err)
	}

	manifestPath := filepath.Join(dir, generation, manifestFile)
	var m Manifest
	if err := readJSON(manifestPath, maxManifestBytes, &m); err != nil {
		t.Fatal(err)
	}
	m.Schema = SchemaVersion + 1
	if err := writeJSONAtomic(manifestPath, m); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "layout") {
		t.Errorf("another layout must be refused, got %v", err)
	}

	for _, pointer := range []string{"../../etc", "gen-20990102T030405Z/../..", "", "somewhere"} {
		if err := os.WriteFile(filepath.Join(dir, currentFile), []byte(pointer), filePerm); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir); err == nil {
			t.Errorf("pointer %q must be refused", pointer)
		}
	}
}

// TestOpenWhileTheIndexIsReplaced checks the moment an update finishes
// between reading the pointer and reading the generation it named: the old
// generation is gone, so the pointer is read again and the new index
// opens.
func TestOpenWhileTheIndexIsReplaced(t *testing.T) {
	ix, _, dir := buildIndex(t)
	first, err := currentGeneration(dir)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	opened, err := followPointer(dir, func(dir, generationDir string) (*Index, error) {
		if calls++; calls == 1 {
			// An update publishes now, which removes the generation this
			// call was just handed.
			later := time.Now().Add(time.Hour)
			if _, err := publish(dir, ix.data, Manifest{Products: ix.Manifest.Products}, later); err != nil {
				t.Fatal(err)
			}
		}
		return openGeneration(dir, generationDir)
	})
	if err != nil {
		t.Fatalf("opening while the index is replaced: %v", err)
	}
	second, _ := currentGeneration(dir)
	if calls != 2 || second == first || !opened.Manifest.Built.After(ix.Manifest.Built) {
		t.Errorf("calls %d, generation %s then %s: want the new index on the second try", calls, first, second)
	}
	if _, err := os.Stat(filepath.Join(dir, first)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the replaced generation must be gone: %v", err)
	}
}

// TestPointerToMissingGeneration checks that a pointer naming a generation
// that is not there is reported as damage, after a bounded number of
// tries, and is not mistaken for "no index yet".
func TestPointerToMissingGeneration(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, currentFile), []byte("gen-20990102T030405Z\n"), filePerm); err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]func() error{
		"Open":         func() error { _, err := Open(dir); return err },
		"ReadManifest": func() error { _, err := ReadManifest(dir); return err },
	} {
		err := open()
		if err == nil || errors.Is(err, ErrNoIndex) || !strings.Contains(err.Error(), "damaged") {
			t.Errorf("%s = %v, want a damaged-index error", name, err)
		}
	}
}

// TestLoadedRecordsAreCleaned checks that an index edited by hand cannot
// put control characters or impossible numbers into a report.
func TestLoadedRecordsAreCleaned(t *testing.T) {
	dir := t.TempDir()
	d := data{
		Schema: SchemaVersion,
		Records: map[string]record{
			"CVE-2099-0001":    {Summary: "bad\x1b]0;title\x07 text", Severity: "<b>", Score: 99, Likelihood: -3, Published: "yesterday"},
			"not-an-id\x1b[2J": {Summary: "dropped"},
		},
		Products: map[string][]applicability{
			"a:example:thing": {{ID: "CVE-2099-0001", Criteria: []Criterion{{}}}, {ID: "not-an-id\x1b[2J", Criteria: []Criterion{{}}}},
		},
	}
	if _, err := publish(dir, d, Manifest{Products: []string{"a:example:thing"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ix, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := ix.Match("cpe:2.3:a:example:thing", "1.0")
	if len(got) != 1 {
		t.Fatalf("Match = %+v, want the one well-formed record", got)
	}
	v := got[0]
	if v.Summary != "bad ]0;title text" || v.Severity != "" || v.Score != 10 || v.Likelihood != 0 || v.Published != "" {
		t.Errorf("record was not cleaned: %+v", v)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), `\u001b`) {
		t.Errorf("an escape character reached the output: %s", raw)
	}
}

// TestPublishLeavesNoTemporaryFiles checks the folder after a publish.
func TestPublishLeavesNoTemporaryFiles(t *testing.T) {
	_, _, dir := buildIndex(t)
	filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(path, tempSuffix) {
			t.Errorf("temporary file left behind: %s", path)
		}
		return err
	})
}

// TestStaleness checks when an index is reported as out of date.
func TestStaleness(t *testing.T) {
	built := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	m := Manifest{Built: built}
	if m.Stale(built.Add(StaleAfter - time.Hour)) {
		t.Error("an index younger than StaleAfter is not stale")
	}
	if !m.Stale(built.Add(StaleAfter + time.Hour)) {
		t.Error("an index older than StaleAfter is stale")
	}
}

// TestDefaultDir checks the environment override.
func TestDefaultDir(t *testing.T) {
	t.Setenv(DirEnv, "/made/up/dir")
	if dir, err := DefaultDir(); err != nil || dir != "/made/up/dir" {
		t.Errorf("DefaultDir = %q, %v", dir, err)
	}
	t.Setenv(DirEnv, "")
	dir, err := DefaultDir()
	if err != nil || !strings.HasSuffix(dir, filepath.Join("raadmap", "vuln")) {
		t.Errorf("DefaultDir = %q, %v", dir, err)
	}
}
