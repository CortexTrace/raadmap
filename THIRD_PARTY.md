# Third-party components

This page lists what is compiled into RaadMap besides its own code and data,
with the licence of each component and where that licence was checked. Only
permissive licences (MIT, BSD, Apache-2.0, ISC) are accepted for code.
[NOTICE](NOTICE) carries the copyright lines. See also
[CLEAN_ROOM.md](CLEAN_ROOM.md).

## Go modules

A compiled copy of RaadMap contains all three modules, and the Go standard library
and runtime. [NOTICE](NOTICE) gives the copyright notice of each, and the full text of
each licence goes with every released copy of the program. A test
(`TestEveryModuleIsNamedInTheLicencePapers` in `cmd/raadmap`) fails when `go.mod`
names a module, or a version of one, that this table, `NOTICE` or `CONTRIBUTING.md`
does not name on a line that begins with its path and gives its licence. A second
(`TestTheGoReleaseIsNamedInTheLicencePapers`) holds the last row of the table to the
Go release `go.mod` names, and `NOTICE` to naming the same code.

| Module | Version | Licence | Where checked |
|---|---|---|---|
| `go.yaml.in/yaml/v3` | v3.0.6 | MIT (files ported from libyaml) and Apache-2.0 (the rest) | `LICENSE` and `NOTICE` inside the module archive from proxy.golang.org (`go.yaml.in/yaml/v3@v3.0.6`), and the project repository `https://github.com/yaml/go-yaml`, checked 2026-12-14 |
| `golang.org/x/net` | v0.65.0 | BSD-3-Clause, with the Go project's patent grant | `LICENSE` and `PATENTS` inside the module archive from proxy.golang.org (`golang.org/x/net@v0.65.0`), which the proxy records as built from `https://go.googlesource.com/net`, checked 2026-12-15 |
| `golang.org/x/sys` | v0.51.0 | BSD-3-Clause, with the Go project's patent grant | `LICENSE` and `PATENTS` inside the module archive from proxy.golang.org (`golang.org/x/sys@v0.51.0`), which the proxy records as built from `https://go.googlesource.com/sys`, checked 2026-12-15 |
| The Go standard library and runtime | The Go release `go.mod` names, 1.26.4 | BSD-3-Clause, with the Go project's patent grant | `LICENSE` and `PATENTS` of the Go 1.26.4 distribution as installed on the build machine, checked 2026-12-16. The `LICENSE` is word for word that of `golang.org/x/net` above |

`go.yaml.in/yaml/v3` is the YAML organisation's maintained continuation of
`gopkg.in/yaml.v3`, which is archived. It reads the fingerprint database.

`golang.org/x/net` is the Go project's own networking library. Local
network discovery (`internal/discover`) uses four of its packages: `icmp`,
with `ipv4` and `ipv6`, to send echo requests through the sockets an
unprivileged program may open, and `route` to read the neighbour table of
macOS and the BSDs. `golang.org/x/sys` comes with it: `ipv4` and `ipv6`
call it for socket options.

The vulnerability index (`internal/cpe`, `internal/vuln`, `internal/vulncli`)
uses the Go standard library only and adds no module. `internal/components`
reads its table with the YAML module above.

## Data compiled into the program

| Data | Version | Licence | Where checked |
|---|---|---|---|
| IANA Service Name and Transport Protocol Port Number Registry, TCP assignments (`internal/probe/registered_iana_tcp.tsv`) | Retrieved 2026-12-15 | Public domain (CC0 1.0): IANA and the IETF dedicate the protocol registries to the public domain | The joint statement at `https://www.iana.org/help/licensing-terms`, checked 2026-12-15 |

The registry gives the service a port number is registered for, which a
record of an unidentified port carries as a guess. Only the port (or port
range) and the service name of each TCP assignment are kept.

`db/components.yaml` lists, for three products, the names of their programs and
modules. The names are facts taken from each project's own documentation, and each
list in the file records the page it was read from and the date. No sentence of those
pages is copied.

## Fingerprints

No fingerprint collection of a third party is used. Every fingerprint in `db/` is
RaadMap's own observation, or is written from an RFC or a vendor's documentation, as
its `source` records. RaadMap recognises other software from its public network
replies; the recorded samples were made by running those programs on our own machines,
and no code from them is in RaadMap.

## What is not compiled in

No vulnerability data and no registry of hardware addresses is in the repository or
in the program. `raadmap vuln update` and `raadmap vendor update` download them from
their publishers, and only when the user runs them.
[docs/VULNERABILITIES.md](docs/VULNERABILITIES.md), "Sources and notices", and
[docs/VENDORS.md](docs/VENDORS.md), "Why the lists are not built in", name the
sources and the terms each sets.
