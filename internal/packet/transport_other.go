//go:build !(linux || darwin || dragonfly || freebsd || netbsd || openbsd)

package packet

// Open reports that this system has no packet transport. On Windows a
// program cannot read the replies to segments it builds itself without a
// capture driver, and RaadMap ships none.
func Open(func(Reply)) (Transport, error) {
	return nil, ErrUnsupported
}

// PermissionHelp says what a packet scan needs on this system: nothing
// would do, since this system has no packet transport (Open), so it names
// the systems that have one.
func PermissionHelp() string {
	return "run RaadMap on Linux, macOS or a system of the BSD family, which offer it"
}
