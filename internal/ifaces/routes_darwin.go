//go:build darwin

package ifaces

import "syscall"

// learntFlags mark an entry the system made for itself when a neighbour
// was resolved: one that carries link-layer information, and one cloned
// from the route of its network (route(4)).
const learntFlags = syscall.RTF_LLINFO | syscall.RTF_WASCLONED
