//go:build dragonfly || freebsd || netbsd || openbsd

package ifaces

import "syscall"

// learntFlags mark an entry the system made for itself when a neighbour
// was resolved: one that carries link-layer information (route(4)).
const learntFlags = syscall.RTF_LLINFO
