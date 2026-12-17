//go:build unix

package scan

import "syscall"

// maxSensibleFiles caps the file limit we act on; some systems report a
// limit so large it means "unlimited".
const maxSensibleFiles = 1 << 20

// fileLimit returns how many files this process may have open at once, or
// zero when the system does not say.
func fileLimit() int {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return 0
	}
	if lim.Cur > maxSensibleFiles {
		return maxSensibleFiles
	}
	return int(lim.Cur)
}
