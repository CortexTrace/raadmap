package scan

import "time"

// Sizing of the number of connection attempts in flight.
const (
	// maxSensibleFiles caps the file limit we act on; some systems report a
	// limit so large it means "unlimited".
	maxSensibleFiles = 1 << 20
	// reservedFiles are kept back for the program's own needs: output files,
	// the terminal, the resolver.
	reservedFiles = 64
	// fallbackSocketBudget is used when the system states no file limit.
	fallbackSocketBudget = 512
	// MaxAutoConcurrency is the most attempts AutoConcurrency suggests.
	MaxAutoConcurrency = 8192
)

// SocketBudget returns how many sockets a scan may hold open at once on
// this machine: its limit on open files, less a reserve.
func SocketBudget() int {
	limit := fileLimit()
	if limit == 0 {
		return fallbackSocketBudget
	}
	return max(limit-reservedFiles, 1)
}

// AutoConcurrency suggests how many connection attempts to keep in flight
// for a rate and a connection timeout. A port that never answers holds its
// attempt for the whole timeout, so sustaining the rate against a filter
// that drops everything takes rate times timeout attempts in flight; fewer
// and the scan falls behind its rate, more gains nothing. The suggestion is
// never below DefaultConcurrency nor above MaxAutoConcurrency.
func AutoConcurrency(rate int, timeout time.Duration) int {
	need := int(float64(rate) * timeout.Seconds())
	return min(max(need, DefaultConcurrency), MaxAutoConcurrency)
}
