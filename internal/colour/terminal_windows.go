//go:build windows

package colour

import "golang.org/x/sys/windows"

// isTerminal reports whether a handle is a console: whether the system can
// read a console's mode from it.
func isTerminal(descriptor uintptr) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(descriptor), &mode) == nil
}

// enableSequences switches on the console's virtual terminal processing,
// which makes it act on escape sequences, and reports whether it is on. A
// console of Windows 10 or later has it; an older one refuses the mode,
// and the answer is then false, so that plain text is written. A mode it
// changes is remembered, so that Restore gives the console back as it was
// when the program exits.
func enableSequences(descriptor uintptr) bool {
	handle := windows.Handle(descriptor)
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}
	if windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
		return false
	}
	remember(func() { _ = windows.SetConsoleMode(handle, mode) })
	return true
}
