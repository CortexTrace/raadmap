package dnsclient

import "github.com/cortextrace/raadmap/internal/realnet"

// The tests of this package may use the real network for this machine's
// own addresses only. The guard that holds them to it is switched on here,
// before the first of them runs (internal/realnet).
func init() {
	realnet.Guard()
}
