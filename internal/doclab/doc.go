// Package doclab is the small laboratory the documentation's examples are
// run in. An example of program output on a page of the documentation, which
// is any Markdown file of the repository, is never written by hand: it is
// what the command its marker names printed in this laboratory, and a test
// runs the command again and fails when the page shows anything else
// (cmd/raadmap, TestDocumentedExamplesAreRuns).
//
// The laboratory has five parts:
//
//   - Stand-in services (Start). Small listeners on fixed ports of this
//     machine's loopback address that answer as real services do: an SSH
//     server that sends an exchange recorded from OpenSSH, a mail server, a
//     web application behind a front server and inside TLS, and a web
//     application nothing in the database names. The scanner connects to
//     them as it would to any host.
//   - A recorded vulnerability index (Sources, BuildIndex). The answers of
//     the three public sources, in the sources' own layouts, for a handful
//     of invented records (testdata/index), served by a stand-in on this
//     machine and built into an index by the function "raadmap vuln update"
//     calls, stamped with one invented time.
//   - A scripted local network (Networks, NetworkScript, DeviceNames). The
//     networks a machine is attached to, the neighbour table its operating
//     system keeps and what each device answers, for the examples of local
//     network discovery. No real network answers the same way twice, so
//     those examples are runs of the whole command on this network: the
//     command's plan, sweep and report are the real ones, and only the
//     network under them is scripted (discover.NewScripted).
//   - A recorded registry of hardware address blocks (Registries,
//     BuildRegistry). Listings in the layout of the IEEE's public listings,
//     for invented organisations, served by a stand-in on this machine and
//     built into a local copy by the function "raadmap vendor update"
//     calls, stamped with the same invented time.
//   - The pages (Examples, Check, Refused, Prose). The markers that name
//     an example's command, the comparison of what a page shows with what
//     the command prints, and the rule that every block of a page is such
//     an example or input a reader types or writes.
//
// Nothing here touches a network beyond the loopback interface. Every
// vulnerability identifier is invented (the year 2099), every address of
// the scripted network is reserved for documentation and every organisation
// of the registry is made up, so the examples state nothing about a real
// host, a real product or a real maker.
//
// The package is imported by tests only. It is an ordinary package, not a
// test file, because the tests of more than one package use it.
package doclab
