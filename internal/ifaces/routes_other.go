//go:build !(linux || windows || darwin || dragonfly || freebsd || netbsd || openbsd)

package ifaces

// systemRoutes has no routing table to read on this system.
func systemRoutes() ([]Route, error) {
	return nil, ErrRoutesUnavailable
}
