//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestResultsFilesArePrivateAndNoLinkInASharedFolderIsFollowed holds the
// results files to three rules: a new one is readable by its owner alone,
// an existing one keeps its mode, and a symbolic link in a folder other
// users may write is refused, for every way a file is written (replaced,
// added to, and the file a continued scan rewrites), while a link in the
// user's own folder is followed as before.
func TestResultsFilesArePrivateAndNoLinkInASharedFolderIsFollowed(t *testing.T) {
	port, _ := countingGreeter(t)
	scan := []string{"-sT", "-Pn", "-n", "--no-vuln", "-q", "-p", port, "127.0.0.1"}
	own, private := t.TempDir(), t.TempDir()
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}

	fresh := filepath.Join(own, "fresh.jsonl")
	kept := filepath.Join(own, "kept.txt")
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(kept, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := raadmap("", append(scan, "-oJ", fresh, "-oN", kept)...); got.code != exitOK {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	for path, want := range map[string]os.FileMode{fresh: 0o600, kept: 0o644} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v", filepath.Base(path), info.Mode().Perm(), want)
		}
	}

	target := filepath.Join(private, "not-a-report.txt")
	const unrelated = "unrelated content\n"
	if err := os.WriteFile(target, []byte(unrelated), 0o600); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(shared, "scan.txt")
	if err := os.Symlink(target, planted); err != nil {
		t.Fatal(err)
	}
	plantedJSON := filepath.Join(shared, "scan.jsonl")
	if err := os.Symlink(target, plantedJSON); err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string][]string{
		"replaced":     {"-oN", planted},
		"added to":     {"--append-output", "-oN", planted},
		"every format": {"-oA", filepath.Join(shared, "scan")},
		"JSON lines":   {"-oJ", plantedJSON},
	} {
		got := raadmap("", append(scan, extra...)...)
		if got.code == exitOK {
			t.Errorf("%s: a link in a shared folder was followed", name)
		}
		wantAll(t, name, got.stderr, "scan.", "link in a shared folder is not followed")
		if readFile(t, target) != unrelated {
			t.Fatalf("%s: the file behind the link was written", name)
		}
	}

	// The file a continued scan rewrites is held to the same rule.
	earlier := filepath.Join(private, "earlier.jsonl")
	handedOver(t, earlier, scan...)
	held := readFile(t, earlier)
	linkedEarlier := filepath.Join(shared, "earlier.jsonl")
	if err := os.Symlink(earlier, linkedEarlier); err != nil {
		t.Fatal(err)
	}
	got := raadmap("", append(append([]string{"--resume", linkedEarlier}, scan...), "-oJ", linkedEarlier)...)
	if got.code == exitOK {
		t.Error("the file of a continued scan was rewritten through a link in a shared folder")
	}
	wantAll(t, "the continued scan", got.stderr, "earlier.jsonl", "link in a shared folder is not followed")
	if readFile(t, earlier) != held {
		t.Error("the file behind the link of a continued scan was written")
	}

	// The same link in the user's own folder is followed, as one to
	// /dev/stdout is.
	ownLink := filepath.Join(own, "scan.txt")
	if err := os.Symlink(target, ownLink); err != nil {
		t.Fatal(err)
	}
	if got := raadmap("", append(scan, "-oN", ownLink)...); got.code != exitOK {
		t.Fatalf("a link in the user's own folder: exit %d: %s", got.code, got.stderr)
	}
	if !strings.HasPrefix(readFile(t, target), "RaadMap") {
		t.Error("a link in the user's own folder was not followed")
	}
}
