//go:build !(darwin || freebsd || netbsd || openbsd || dragonfly || linux || windows)

package colour

// isTerminal reports false: this system has no way RaadMap knows of to
// tell a terminal from a file, so colour is used only when asked for.
func isTerminal(uintptr) bool {
	return false
}

// enableSequences reports false, for the same reason.
func enableSequences(uintptr) bool {
	return false
}
