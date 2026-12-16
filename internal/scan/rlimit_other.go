//go:build !unix

package scan

// fileLimit returns zero: this system does not state a limit we can read,
// so SocketBudget falls back to its conservative default.
func fileLimit() int {
	return 0
}
