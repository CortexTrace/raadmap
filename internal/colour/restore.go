package colour

import "sync"

// This file keeps what was changed about a terminal to make it show
// colour, so that it can be put back when the program ends. Only Windows
// changes anything: a console's virtual terminal processing is switched on
// (terminal_windows.go), and a console is shared with the shell that
// started the program, which should get it back as it was.

// undo holds the changes made to terminals, each as the function that
// reverses it, in the order they were made.
var undo struct {
	mu    sync.Mutex
	steps []func()
}

// remember records how to reverse a change made to a terminal.
func remember(step func()) {
	undo.mu.Lock()
	defer undo.mu.Unlock()
	undo.steps = append(undo.steps, step)
}

// Restore puts every terminal the program changed back as it found it, the
// latest change first, and forgets the changes, so that a second call does
// nothing. The program calls it as it exits. Where nothing was changed it
// does nothing.
func Restore() {
	undo.mu.Lock()
	steps := undo.steps
	undo.steps = nil
	undo.mu.Unlock()
	for i := len(steps) - 1; i >= 0; i-- {
		steps[i]()
	}
}
