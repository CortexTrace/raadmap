package main

import (
	"reflect"
	"testing"
)

// TestPyAssignments reads a module of literal tables, with comments, byte
// strings with escapes, adjacent strings joined, tuples and numbers, and
// skips an assignment whose value is not a literal.
func TestPyAssignments(t *testing.T) {
	src := `"""A module."""
# A comment.
TABLE = {
    "banners": [b"220 ready\r\n", "SSH-2.0-" "x"],  # joined
    "ports": (22, 2222),
    "on": True,
}
SKIPPED = compute()
NAME = 'a\x41'
`
	got, _ := pyAssignments(src)
	want := map[string]any{
		"TABLE": map[string]any{
			"banners": []any{"220 ready\r\n", "SSH-2.0-x"},
			"ports":   []any{22.0, 2222.0},
			"on":      true,
		},
		"NAME": "aA",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pyAssignments = %#v, want %#v", got, want)
	}
}

// TestPyNotes files each comment with the value it belongs to: a comment
// on a line of its own with the item after it, one that ends a line with
// the item that line holds, and a value's notes with those of the tables
// above it.
func TestPyNotes(t *testing.T) {
	src := `SIGS = {
    # Release banners
    "banners": {
        # Version 2 and later
        "v2": [
            "SSH-2.0-A",
            "SSH-2.0-B",  # Classic default
        ],
    },
    "digests": {
        # Captured from a running container
        "abc": {"library": "x"},  # second note
    },
    # A comment closing the table, before no item
}
`
	_, notes := pyAssignments(src)
	cases := []struct {
		path []string
		want string
	}{
		{[]string{"SIGS", "banners", "v2", "0"}, "Release banners; Version 2 and later"},
		{[]string{"SIGS", "banners", "v2", "1"}, "Release banners; Version 2 and later; Classic default"},
		{[]string{"SIGS", "digests", "abc"}, "Captured from a running container; second note"},
		{[]string{"SIGS", "digests", "abc", "library"}, "Captured from a running container; second note"},
	}
	for _, c := range cases {
		if got := notes.of(c.path); got != c.want {
			t.Errorf("notes of %q = %q, want %q", c.path, got, c.want)
		}
	}
}

// TestTakenFromProgramFiles leaves out a program's default unless the
// collection says it recorded the value from a running program, and keeps
// a row that names no program.
func TestTakenFromProgramFiles(t *testing.T) {
	cases := []struct {
		honeypot, note string
		want           bool
	}{
		{"Dionaea", "welcome_msg in Dionaea's shipped ftp.yaml", true},
		{"Cowrie", "Cowrie's long-standing built-in default `[ssh] version`", true},
		{"Cowrie", "Cowrie's default SSH/Telnet listen ports", true},
		{"Mailoney", "", true},
		{"Cowrie", "Cowrie (Twisted Conch) with stock cowrie.cfg.dist algorithm lists, measured 2026-12", false},
		{"Cowrie", "Cowrie default config (captured from cowrie/cowrie:latest)", false},
		{genericHoneypot, "service names a honeypot in its own banner", false},
		{"Cowrie", "version string, not measured", true},
		{"Cowrie", "never observed live; from the docs", true},
		{"Cowrie", "unmeasured default", true},
		{"Dionaea", "observed in the shipped ftp.yaml", true},
		{"Conpot", "captured from its default template", true},
	}
	for _, c := range cases {
		if got := takenFromProgramFiles(c.honeypot, c.note); got != c.want {
			t.Errorf("takenFromProgramFiles(%q, %q) = %v, want %v", c.honeypot, c.note, got, c.want)
		}
	}
}
