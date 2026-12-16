// Package maker names the maker of a network device from its hardware
// address, using the public assignments of the IEEE Registration Authority.
//
// # What the callers use
//
// Local network discovery calls one function, whose signature is fixed:
//
//	vendor.Lookup(hardwareAddress string) (vendor string, kind string)
//
// kind is output.AddressUniversal for an address from a block the IEEE
// assigned to a maker, and output.AddressLocal for a locally administered
// address, which was set by software or randomised for privacy and so
// names no maker. A locally administered address is never given a vendor.
// A *Table has a Lookup method with the same signature, for a caller that
// prefers to hold the registry itself, and Fill writes both answers into
// an output.Neighbour.
//
// # Where the registry comes from
//
// The IEEE publishes its assignments as public listings but states no
// terms for reusing them, so RaadMap does not carry a copy. The command
// "raadmap vendor update" (Run) downloads the listings from the IEEE's
// own addresses into the user's cache directory, and only when the user
// runs it. Lookups read that copy and never use the network. With no copy
// a lookup still tells a universal address from a local one, and Note says
// how to fetch the registry. docs/VENDORS.md is the guide for users, and
// gives the addresses.
//
// # Text from the registry is untrusted
//
// An organisation's name is text someone else wrote. It is cleaned of
// control characters and bounded when the copy is built, and the report
// writers clean it again like any other text a device supplied.
//
// # Keep this package flat
//
// The Go tool treats the sub-directories of a directory named "vendor" as
// copies of other people's code: the pattern ./... does not match them and
// they are left out of a published module. This directory therefore holds
// one package and no sub-directory, not even testdata; the tests keep
// their small fixtures in Go source.
package maker
