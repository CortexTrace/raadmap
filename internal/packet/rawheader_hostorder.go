//go:build darwin || dragonfly || netbsd

package packet

// rawHeaderHostOrder says that this system wants the total length and
// fragment fields of an IPv4 header handed to it whole (IP_HDRINCL) in the
// byte order of the machine, as these systems' ip(4) pages say.
const rawHeaderHostOrder = true
