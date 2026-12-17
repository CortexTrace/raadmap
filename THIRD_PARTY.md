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
macOS and the BSDs. The list of interfaces and routes (`internal/ifaces`)
uses `route` as well, for the routes of those systems, and the resolver
that asks the DNS servers an operator names (`internal/dnsclient`) uses
`dns/dnsmessage` to write and read DNS messages. `golang.org/x/sys` comes
with `ipv4` and `ipv6`, which call it for socket options, and its `windows`
package reads the routes of Windows for `internal/ifaces`. The packet layer
of the half-open scan (`internal/packet`) calls `golang.org/x/sys` directly
as well, to set aside the local port its probes leave from; it adds no
module.

The vulnerability index (`internal/cpe`, `internal/vuln`, `internal/vulncli`)
uses the Go standard library only and adds no module. `internal/components`
reads its table with the YAML module above.

## Data compiled into the program

| Data | Version | Licence | Where checked |
|---|---|---|---|
| IANA Service Name and Transport Protocol Port Number Registry, TCP assignments (`internal/probe/registered_iana_tcp.tsv`) | Retrieved 2026-12-15 | Public domain (CC0 1.0): IANA and the IETF dedicate the protocol registries to the public domain | The joint statement at `https://www.iana.org/help/licensing-terms`, checked 2026-12-15 |
| IANA Service Name and Transport Protocol Port Number Registry, SCTP assignments (`internal/ports/sctp.go`) | Retrieved 2026-12-17 | Public domain (CC0 1.0), as above | The same statement, checked 2026-12-17 |
| IANA Assigned Internet Protocol Numbers (`internal/ipproto/iana_protocols.tsv`) | Registry updated 2026-03-09, retrieved 2026-12-17 | Public domain (CC0 1.0), as above | The same statement, checked 2026-12-17 |

The port registry gives the service a port number is registered for, which a
record of an unidentified port carries as a guess. Only the port (or port
range) and the service name of each TCP assignment are kept, and the port and
service name of each SCTP assignment to a single port, which are also the
ports an SCTP scan tries by default. The protocol numbers registry names each
protocol of the IP protocol scan; the number, the keyword and whether each is
an IPv6 extension header are kept. Each file records the address and the
SHA-256 of the copy it was made from.

`db/components.yaml` lists, for three products, the names of their programs and
modules. The names are facts taken from each project's own documentation, and each
list in the file records the page it was read from and the date. No sentence of those
pages is copied.

## Fingerprint collections and detector code

Part of what RaadMap recognises was converted from the collections below, each
under a permissive licence checked at the pinned commit. Their data is converted
into RaadMap's own formats by `tools/convert` and compiled in as the files named;
where code was ported, it was rewritten into RaadMap's probe engine. Every
converted fingerprint records the row of this table it came from in its `source`,
and RaadMap's own fingerprints are tried before converted ones and win wherever
both match. The copyright line and the licence text of each source are given
under [Licence texts of the converted sources](#licence-texts-of-the-converted-sources).

| Source | Pinned commit | Licence | What was taken | Compiled in as |
|---|---|---|---|---|
| Recog, https://github.com/rapid7/recog | `f1191e24332c51d6a3d98457f64fba8dec340784` | BSD-2-Clause (`COPYING` and `LICENSE` at that commit, checked 2026-12-17) | The patterns of 23 files of `xml/` (web server headers, page titles, cookies, sign-in realms, SSH, FTP, SMTP, POP3, IMAP, news and telnet greetings, MySQL handshakes and errors, SNMP system descriptions and identifiers, name server versions, RTSP and SIP headers, certificate subjects and issuers, and JARM fingerprints), with their product, version, system and device values, product identifiers and example texts | `db/converted-*.yaml`, `db/cpe-converted.yaml`, `db/testdata/converted-examples.yaml` |
| ssh-audit, https://github.com/jtesta/ssh-audit | `c5ed3036ae938ca06052257c867feffcdd881397` | MIT (`LICENSE` at that commit, checked 2026-12-17) | The ten patterns of its software parser (`src/ssh_audit/software.py`) that read the product and version from an SSH identification string, with the product names of `product.py`; and, from `ssh2_kexdb.py`, the release of OpenSSH, Dropbear and libssh in which each of 377 algorithms first appeared, was switched off by default and was removed | `db/converted-ssh.yaml`, `internal/probe/sshmsg/converted_algorithms.go` |
| fingerprintx, https://github.com/praetorian-inc/fingerprintx | `48019490954a735898405a4aa304067a18d8ee7b` | Apache-2.0 (`LICENSE` at that commit, checked 2026-12-17; the repository ships no `NOTICE` file) | The method of ten of its service detectors in `pkg/plugins/services` (Microsoft SQL Server, Oracle listener, Java debug wire protocol, Java RMI, Cassandra, DB2, IPMI and OpenVPN, and the port mapper and Modbus requests checked against their specifications): which request each sends and which field of the answer names the product and its version, rewritten as RaadMap probes and decoders and changed to RaadMap's probe engine | `internal/probe/services.go`, `internal/probe/fields/decode_data.go`, `db/ported.yaml` |
| JARM, https://github.com/salesforce/jarm | `e00ad79b02166568048266054a38470f4814c868` | BSD-3-Clause (`LICENSE.txt` at that commit, checked 2026-12-17) | The ten TLS client hellos of `jarm.py`, the way each server hello is read and the way the ten answers are summed into one fingerprint, ported to Go; the fingerprint of a test server matches the reference implementation's character for character | `internal/jarm` |
| nuclei-templates, https://github.com/projectdiscovery/nuclei-templates | `28e9335acea7c5fdaf5c795d69fdf3833c1d520c` | MIT (`LICENSE.md` at that commit, checked 2026-12-17) | The matchers of the 67 templates of `network/detection` that read a service's own greeting, as patterns, with the product each names; and the matchers of two templates of `network/honeypot` whose matched text RaadMap's own probes draw, as honeypot signatures | `db/converted-network.yaml`, `db/converted-honeypots.yaml`, `db/testdata/converted-examples.yaml` |
| MIRAGE, https://github.com/an5ha6/MIRAGE | `4bb1783beaf2be1cb3417f536405f0529de1441e` | MIT (`LICENSE` at that commit, checked 2026-12-17) | Two honeypot signatures of `mirage/probe/signatures.json`, with their weights: the server algorithm digest its note records as measured from Cowrie running, and the pattern for a service greeting that names a honeypot program. `tools/convert` reads the whole file and leaves out every other signature and every default port set, which the collection took from honeypot programs' own files | `db/converted-honeypots.yaml` |
| potsnitch, https://github.com/f0rw4rd/potsnitch | `45cdd2c97959a26ae83f306175f69461242a3127` | MIT (`LICENSE` at that commit, checked 2026-12-17) | Nothing at this commit. The converter reads `potsnitch/signatures/versions.py` and leaves out every row it converts: each is a honeypot program's default the collection does not say it recorded from the program running, so it is taken as coming from the program's own files, and RaadMap records those defaults by running the programs instead (docs/DATABASE.md, "Converted fingerprints") | Nothing |

## Licence texts of the converted sources

### Recog

> Copyright (c) 2014-2015, Rapid7
> All rights reserved.
>
> Redistribution and use in source and binary forms, with or without modification,
> are permitted provided that the following conditions are met:
>
> * Redistributions of source code must retain the above copyright notice, this
>   list of conditions and the following disclaimer.
>
> * Redistributions in binary form must reproduce the above copyright notice, this
>   list of conditions and the following disclaimer in the documentation and/or
>   other materials provided with the distribution.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
> ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
> WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
> DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
> ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
> (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
> LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
> ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
> (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
> SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### ssh-audit

> The MIT License (MIT)
>
> Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
> Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in
> all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
> THE SOFTWARE.

### fingerprintx

> Copyright 2022 Praetorian Security, Inc.
>
> Licensed under the Apache License, Version 2.0 (the "License"); you may not use
> this file except in compliance with the License. You may obtain a copy of the
> License at http://www.apache.org/licenses/LICENSE-2.0

The full text of the Apache License, Version 2.0, is RaadMap's own
[LICENSE](LICENSE). The files named in the table above carry the notice that
they were changed.

### JARM

> Copyright (c) 2020, Salesforce.com, Inc.
> All rights reserved.
>
> Redistribution and use in source and binary forms, with or without modification,
> are permitted provided that the following conditions are met:
>
> * Redistributions of source code must retain the above copyright notice, this
>   list of conditions and the following disclaimer.
>
> * Redistributions in binary form must reproduce the above copyright notice, this
>   list of conditions and the following disclaimer in the documentation and/or
>   other materials provided with the distribution.
>
> * Neither the name of Salesforce.com nor the names of its contributors may be
>   used to endorse or promote products derived from this software without
>   specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
> ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
> WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
> DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
> ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
> (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
> LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
> ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
> (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
> SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### nuclei-templates

> MIT License
>
> Copyright (c) 2025 ProjectDiscovery, Inc.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

### MIRAGE

> MIT License
>
> Copyright (c) 2026 anch
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

### potsnitch

> MIT License
>
> Copyright (c) 2025
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

## What is not compiled in

No vulnerability data and no registry of hardware addresses is in the repository or
in the program. `raadmap vuln update` and `raadmap vendor update` download them from
their publishers, and only when the user runs them.
[docs/VULNERABILITIES.md](docs/VULNERABILITIES.md), "Sources and notices", and
[docs/VENDORS.md](docs/VENDORS.md), "Why the lists are not built in", name the
sources and the terms each sets.
