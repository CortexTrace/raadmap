package realnet

// The tests of this package run with the guard on, like those of every
// package that can reach the real network. It is switched on here, before
// the first of them runs.
func init() {
	Guard()
}
