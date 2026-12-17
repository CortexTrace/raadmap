//go:build linux || freebsd || openbsd

package packet

// rawHeaderHostOrder says that this system wants an IPv4 header handed to
// it whole (IP_HDRINCL) in network byte order throughout: Linux always has,
// and FreeBSD has since its release 11 (OpenBSD since 6.0).
const rawHeaderHostOrder = false
