package completion

import "github.com/cortextrace/raadmap/internal/realnet"

// The tests of this package open no connection, but the package is built
// with code that could. The guard that holds every test to this machine's
// own addresses is switched on here, before the first of them runs
// (internal/realnet).
func init() {
	realnet.Guard()
}
