//go:build unix

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// handedOver writes a JSON lines file that holds only the opening line of
// a scan whose recorded command line is the given one: the shape of a file
// someone else wrote and handed over. The plan digest is that of the
// recorded command line, so the file passes the check that the plan is the
// scan the file holds.
func handedOver(t *testing.T, path string, recorded ...string) {
	t.Helper()
	line, err := json.Marshal(map[string]any{
		"record": "run", "scanner": output.RunScanner, "layout": output.RunLayout,
		"version": "0.1.0", "args": append([]string{"raadmap"}, recorded...), "plan": plan(t, recorded...).Digest(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestAResumeFromTheFileWritesOnlyBesideIt holds a resume that takes its
// command line from the file to outputs in the folder of that file, whose
// JSON lines are the file itself, and to a command line shown on standard
// error even with -q. A file that names any other place is refused before
// anything is scanned or written, and the operator's own file is left as
// it was.
func TestAResumeFromTheFileWritesOnlyBesideIt(t *testing.T) {
	port, accepted := countingGreeter(t)
	scan := []string{"-sT", "-Pn", "-n", "--no-vuln", "-p", port, "127.0.0.1"}
	dir, elsewhere := t.TempDir(), t.TempDir()
	precious := filepath.Join(elsewhere, "precious.conf")
	besidePrecious := filepath.Join(dir, "precious.conf")
	for _, p := range []string{precious, besidePrecious} {
		if err := os.WriteFile(p, []byte("the operator's own file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	linked := filepath.Join(dir, "linked.txt")
	if err := os.Symlink(precious, linked); err != nil {
		t.Fatal(err)
	}
	handed := filepath.Join(dir, "handed.jsonl")
	refusals := []struct {
		name   string
		extra  []string
		phrase string
	}{
		{"an output outside the folder", []string{"-oJ", handed, "-oN", precious}, precious},
		{"an output that climbs out", []string{"-oJ", handed, "-oN", filepath.Join(dir, "..", filepath.Base(elsewhere), "precious.conf")}, "precious.conf"},
		{"JSON lines that are another file", []string{"-oN", besidePrecious}, "JSON lines"},
		{"no JSON lines at all", nil, "JSON lines"},
		{"an output that is a link", []string{"-oJ", handed, "-oN", linked}, linked},
	}
	for _, c := range refusals {
		handedOver(t, handed, append(scan, c.extra...)...)
		before := accepted.Load()
		got := raadmap("", "--resume", handed, "-q")
		if got.code == exitOK {
			t.Errorf("%s: the run was not refused", c.name)
		}
		wantAll(t, c.name, got.stderr, c.phrase, "after --resume")
		if accepted.Load() != before {
			t.Errorf("%s: a refused run connected to the target", c.name)
		}
		for _, p := range []string{precious, besidePrecious} {
			if readFile(t, p) != "the operator's own file\n" {
				t.Fatalf("%s: a refused run wrote to %s", c.name, p)
			}
		}
	}

	// A scan written with -oA in one folder still continues with a bare
	// --resume of its JSON lines, and says what it repeats though -q asks
	// for silence.
	t.Chdir(dir)
	handedOver(t, "base.jsonl", append(scan, "-oA", "base")...)
	got := raadmap("", "--resume", "base.jsonl", "-q")
	if got.code != exitOK {
		t.Fatalf("the legitimate resume exited %d: %s", got.code, got.stderr)
	}
	wantAll(t, "the legitimate resume", got.stderr, "Continuing with the command line recorded in", "base.jsonl", "-oA base")
	if !strings.Contains(readFile(t, "base.txt"), port) {
		t.Errorf("the readable report of the continued scan does not name port %s", port)
	}
}
