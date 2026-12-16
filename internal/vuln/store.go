package vuln

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Permissions for what an update writes: the index is the user's own.
const (
	dirPerm  = 0o755
	filePerm = 0o644
)

// Names used while an update runs.
const (
	// stagingFolder holds an update in progress, so an interrupted update
	// can continue where it stopped.
	stagingFolder = "staging"
	// lockFile stops two updates from writing the same directory.
	lockFile = "update.lock"
	// tempSuffix marks a file or folder that is still being written.
	tempSuffix = ".tmp"
)

// staleLockAge is how old a lock file must be before another update may
// take it over. An update with no key takes well under an hour, so a lock
// this old was left behind by a process that died.
const staleLockAge = 6 * time.Hour

// generationTimeLayout is the time format in a generation folder's name.
const generationTimeLayout = "20060102T150405Z"

// maxGenerationTries bounds the search for an unused generation name when
// several are built within the same second.
const maxGenerationTries = 1000

// writeFileAtomic writes a file so that a reader sees either the old
// content or the whole new content, never part of it: the bytes go to a
// temporary file in the same folder, are flushed to disk, and the file is
// then renamed into place.
func writeFileAtomic(path string, content []byte) error {
	tmp := path + tempSuffix
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, filePerm)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// writeJSONAtomic encodes v and writes it with writeFileAtomic.
func writeJSONAtomic(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw)
}

// readJSON decodes a bounded file into v.
func readJSON(path string, limit int64, v any) error {
	raw, err := readBounded(path, limit)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// lock is a held update lock.
type lock struct {
	// path is the lock file.
	path string
}

// acquireLock takes the update lock for dir, or reports that another
// update holds it. A lock older than staleLockAge is taken over.
func acquireLock(dir string, now time.Time) (*lock, error) {
	path := filepath.Join(dir, lockFile)
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm)
		if err == nil {
			fmt.Fprintf(f, "pid %d started %s\n", os.Getpid(), now.UTC().Format(time.RFC3339))
			f.Close()
			return &lock{path: path}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, statErr := os.Stat(path)
		if statErr != nil || now.Sub(info.ModTime()) < staleLockAge {
			return nil, fmt.Errorf("another update of %s seems to be running (lock file %s); if none is, delete that file and try again", dir, path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("could not take the update lock %s", path)
}

// release gives the lock up.
func (l *lock) release() {
	os.Remove(l.path)
}

// publish writes a finished index as a new generation and makes it the
// live one. The data and manifest are written into a temporary folder,
// which is renamed to its final name, and only then is the CURRENT file
// replaced, in one rename. A failure at any point leaves the previous
// index in use. It returns the manifest as written.
func publish(dir string, d data, m Manifest, now time.Time) (Manifest, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return Manifest{}, err
	}
	sum := sha256.Sum256(raw)
	m.Schema = SchemaVersion
	m.Built = now.UTC().Truncate(time.Second)
	m.DataBytes = int64(len(raw))
	m.DataSHA256 = hex.EncodeToString(sum[:])

	name, err := unusedGeneration(dir, now)
	if err != nil {
		return Manifest{}, err
	}
	tmp := filepath.Join(dir, name+tempSuffix)
	if err := os.RemoveAll(tmp); err != nil {
		return Manifest{}, err
	}
	if err := os.MkdirAll(tmp, dirPerm); err != nil {
		return Manifest{}, err
	}
	if err := writeFileAtomic(filepath.Join(tmp, dataFile), raw); err != nil {
		os.RemoveAll(tmp)
		return Manifest{}, err
	}
	if err := writeJSONAtomic(filepath.Join(tmp, manifestFile), m); err != nil {
		os.RemoveAll(tmp)
		return Manifest{}, err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		os.RemoveAll(tmp)
		return Manifest{}, err
	}
	if err := writeFileAtomic(filepath.Join(dir, currentFile), []byte(name+"\n")); err != nil {
		os.RemoveAll(filepath.Join(dir, name))
		return Manifest{}, err
	}
	syncDir(dir)
	removeOldGenerations(dir, name)
	return m, nil
}

// unusedGeneration returns a generation folder name for now that does not
// exist yet in dir.
func unusedGeneration(dir string, now time.Time) (string, error) {
	base := generationPrefix + now.UTC().Format(generationTimeLayout)
	name := base
	for i := 1; i <= maxGenerationTries; i++ {
		if _, err := os.Stat(filepath.Join(dir, name)); errors.Is(err, os.ErrNotExist) {
			return name, nil
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return "", fmt.Errorf("no free generation name in %s", dir)
}

// syncDir flushes a folder's entries to disk, so a rename survives a power
// cut. Not every system supports it; a failure is not an error.
func syncDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		f.Sync()
		f.Close()
	}
}

// removeOldGenerations deletes every generation folder except keep, and
// any temporary folder an earlier failed publish left behind. An index that
// is already open has been read into memory, so nothing still needs them.
func removeOldGenerations(dir, keep string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || name == keep || !strings.HasPrefix(name, generationPrefix) {
			continue
		}
		if generationName.MatchString(name) || generationName.MatchString(strings.TrimSuffix(name, tempSuffix)) {
			os.RemoveAll(filepath.Join(dir, name))
		}
	}
}
