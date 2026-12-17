//go:build plan9

package looptest

// refused reports false. The system call package of Plan 9 has no error
// numbers, so a report that nothing listens on a port cannot be told by
// one there, and only an answer counts.
func refused(error) bool {
	return false
}
