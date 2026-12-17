package colour

import (
	"slices"
	"testing"
)

// TestRestoreUndoesEachChangeOnceLatestFirst checks the bookkeeping behind
// Restore: every change remembered is reversed, the latest first, and a
// second call reverses nothing again. On Windows the changes are the
// console modes switched on for colour; elsewhere none is made.
func TestRestoreUndoesEachChangeOnceLatestFirst(t *testing.T) {
	var undone []int
	remember(func() { undone = append(undone, 1) })
	remember(func() { undone = append(undone, 2) })
	Restore()
	if !slices.Equal(undone, []int{2, 1}) {
		t.Fatalf("the changes were reversed as %v, want 2 then 1", undone)
	}
	Restore()
	if len(undone) != 2 {
		t.Errorf("a second Restore reversed changes again: %v", undone)
	}
}
