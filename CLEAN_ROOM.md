# RaadMap is written independently

RaadMap is written from scratch and released under the Apache License 2.0. It copies
no other scanner's code or data: no source code, no probe or fingerprint file, no
script, no document type definition, no stylesheet and no manual wording. Where RaadMap
accepts the option spellings people already type, or writes its results in a layout
existing tools already read, it does so as an interface, written in its own words from
how such tools are commonly used.

The fingerprint database is RaadMap's own. Every fingerprint records where its
knowledge came from: an observation of a real service that was run for the purpose,
with the exact image it was observed on, a protocol standard such as an RFC, or the
vendor's own documentation. The test suite refuses a fingerprint with no source.
[CONTRIBUTING.md](CONTRIBUTING.md), "The clean-room rule", says what a contribution
may and may not draw on, and [THIRD_PARTY.md](THIRD_PARTY.md) lists what is compiled
into the program and under which licences.
