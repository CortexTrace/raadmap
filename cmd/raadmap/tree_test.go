package main

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The tests that read the whole repository read its own files and nothing a
// build or a run leaves beside them. Where git can say which files those
// are, the tracked files are read. Elsewhere, in a copy of the source
// without its repository, the folder is walked, and what the ignore file
// names and every binary file are passed over. Either way the program
// built by "go build ./cmd/raadmap" is not read, so the tests pass straight
// after a build.

// Names and marks used to tell which files belong to the tree.
const (
	// ignoreFile lists, at the root of the repository, what git ignores.
	ignoreFile = ".gitignore"
	// ignoreComment begins a line of the ignore file that is a remark.
	ignoreComment = "#"
	// rootedMark begins a pattern of the ignore file that names a path
	// from the root; any other pattern names a file in whatever folder.
	rootedMark = "/"
	// sniffLength is how many bytes of a file are read to tell whether it
	// is binary: a NUL byte among them means it is.
	sniffLength = 8000
	// nul is the byte no page and no source holds, and the byte git ends
	// each name of a list with.
	nul = "\x00"
)

// treeFiles returns the files of the tree under root, by their names inside
// it with forward slashes, sorted: the tracked files where root is the top
// of a repository, and otherwise the files found by walking.
func treeFiles(t *testing.T, root string) []string {
	t.Helper()
	files, tracked := trackedFiles(root)
	if !tracked {
		var err error
		if files, err = walkedFiles(root); err != nil {
			t.Fatalf("%s could not be read: %v", root, err)
		}
	}
	if len(files) == 0 {
		t.Fatalf("%s holds no file to read", root)
	}
	return files
}

// trackedFiles asks git for the files it tracks under root. ok is false
// where git cannot answer or root is not the top of a repository: a copy of
// the source without its history, a folder a test made, or a machine
// without git. A tracked file that is gone from disc is left out.
func trackedFiles(root string) (files []string, ok bool) {
	prefix, err := exec.Command("git", "-C", root, "rev-parse", "--show-prefix").Output()
	if err != nil || strings.TrimSpace(string(prefix)) != "" {
		return nil, false
	}
	listed, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		return nil, false
	}
	for name := range strings.SplitSeq(string(listed), nul) {
		if name == "" {
			continue
		}
		if info, err := os.Stat(pagePath(root, name)); err == nil && info.Mode().IsRegular() {
			files = append(files, name)
		}
	}
	slices.Sort(files)
	return files, true
}

// walkedFiles walks the tree under root and returns its files, without the
// version control's own records, the files the tree's ignore file names and
// binary files.
func walkedFiles(root string) ([]string, error) {
	ignored := ignorePatterns(root)
	var files []string
	err := filepath.WalkDir(root, func(file string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir() && entry.Name() == versionControl:
			return filepath.SkipDir
		case entry.Name() == versionControl, !entry.Type().IsRegular():
			// In a second working tree the version control is one file
			// that says where the repository is.
			return nil
		}
		name, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		if isIgnored(name, ignored) {
			return nil
		}
		binary, err := isBinary(file)
		if err != nil {
			return err
		}
		if !binary {
			files = append(files, name)
		}
		return nil
	})
	slices.Sort(files)
	return files, err
}

// ignorePatterns reads the patterns of the ignore file at the root of a
// tree, one to a line, without remarks and empty lines. A tree with no such
// file ignores nothing.
func ignorePatterns(root string) []string {
	text, err := os.ReadFile(filepath.Join(root, ignoreFile))
	if err != nil {
		return nil
	}
	var patterns []string
	for line := range strings.Lines(string(text)) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, ignoreComment) {
			patterns = append(patterns, line)
		}
	}
	return patterns
}

// isIgnored reports whether a file matches one of the patterns, read the
// way this repository's ignore file is written: a pattern that begins with
// a slash names a path from the root, and any other is held against the
// file's own name, in whatever folder it is.
func isIgnored(name string, patterns []string) bool {
	for _, pattern := range patterns {
		target := path.Base(name)
		if rooted, found := strings.CutPrefix(pattern, rootedMark); found {
			pattern, target = rooted, name
		}
		if matched, err := path.Match(pattern, target); err == nil && matched {
			return true
		}
	}
	return false
}

// isBinary reports whether a file is binary: one with a NUL byte in its
// first sniffLength bytes.
func isBinary(file string) (bool, error) {
	opened, err := os.Open(file)
	if err != nil {
		return false, err
	}
	defer opened.Close()
	head := make([]byte, sniffLength)
	n, _ := opened.Read(head)
	return bytes.Contains(head[:n], []byte(nul)), nil
}

// writeTree writes files, given by name and text, under a new folder and
// returns the folder.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		writePage(t, root, name, text)
	}
	return root
}

// treeLeftByABuild is a small tree as a build and a run leave it: two
// files of the source, the ignore file, and beside them a built program,
// a test binary, a profile and a file the ignore file names by its path.
var treeLeftByABuild = map[string]string{
	"README.md":        "# A page\n",
	"cmd/tool/main.go": "package main\n",
	ignoreFile:         "# what a build leaves\n/tool\n*.out\n",
	"tool":             "\x7fELF" + nul + nul + "program",
	"cmd/tool.test":    "\xcf\xfa\xed\xfe" + nul + "test binary",
	"cover.out":        "mode: set\n",
	"cmd/tool/tool":    "a script named like the program, deeper in the tree\n",
}

// TestAWalkedTreeLeavesOutWhatABuildLeaves checks the reading of a copy of
// the source that has no repository: the files of the source are found, and
// a file the ignore file names, by its path from the root or by its name,
// and a binary file the ignore file does not name are not. A file deeper in
// the tree that only shares the name of a rooted pattern is read.
func TestAWalkedTreeLeavesOutWhatABuildLeaves(t *testing.T) {
	root := writeTree(t, treeLeftByABuild)
	files, err := walkedFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{ignoreFile, "README.md", "cmd/tool/main.go", "cmd/tool/tool"}; !slices.Equal(files, want) {
		t.Errorf("files read = %q, want %q", files, want)
	}
}

// TestATreeWithARepositoryIsReadByItsTrackedFiles checks the reading of a
// repository: the tracked files are returned, and a file that is not
// tracked is not, ignored or otherwise. A folder inside the repository is
// not its top, so it is walked like a copy. The test makes a repository of
// its own and is skipped on a machine without git.
func TestATreeWithARepositoryIsReadByItsTrackedFiles(t *testing.T) {
	root := writeTree(t, treeLeftByABuild)
	for _, arguments := range [][]string{
		{"init", "--quiet"},
		{"add", "README.md", "cmd/tool/main.go", ignoreFile},
	} {
		command := exec.Command("git", append([]string{"-C", root}, arguments...)...)
		if out, err := command.CombinedOutput(); err != nil {
			t.Skipf("git %s did not run here, so the reading of tracked files is not checked: %v: %s", arguments[0], err, out)
		}
	}
	files, tracked := trackedFiles(root)
	if !tracked {
		t.Fatal("a repository made by git was not read by its tracked files")
	}
	if want := []string{ignoreFile, "README.md", "cmd/tool/main.go"}; !slices.Equal(files, want) {
		t.Errorf("tracked files = %q, want %q", files, want)
	}
	if _, tracked := trackedFiles(filepath.Join(root, "cmd")); tracked {
		t.Error("a folder inside a repository was read as the top of one")
	}
	if got := treeFiles(t, root); !slices.Equal(got, files) {
		t.Errorf("treeFiles = %q, want the tracked files %q", got, files)
	}
}
