# RaadMap is written independently

RaadMap is released under the Apache License 2.0. It copies no code or data from Nmap,
and none from any software under the GPL, the AGPL, the LGPL or a licence that is not
permissive: no source code, no probe or fingerprint file, no script, no document type
definition, no stylesheet and no manual wording. Where RaadMap accepts the option
spellings people already type, or writes its results in a layout existing tools
already read, it does so as an interface, written in its own words from how such tools
are commonly used.

Every fingerprint records where its knowledge came from: an observation of a real
service that was run for the purpose, with the exact image it was observed on, a
protocol standard such as an RFC, the vendor's own documentation, or a permissively
licensed fingerprint collection. A small number of such collections, and the detector
code of permissively licensed projects, have been converted into RaadMap's own formats
or ported into its probe engine; each is named, with its copyright line, its licence
text, the commit used and what was taken, in [THIRD_PARTY.md](THIRD_PARTY.md), and
RaadMap's own fingerprints are tried before converted ones. The test suite refuses a
fingerprint with no source. [CONTRIBUTING.md](CONTRIBUTING.md), "The clean-room rule",
says what a contribution may and may not draw on.

Where a protocol has no public specification, its message layout was learnt from a
permissively licensed description and written anew; no code was taken. The S7
identification probe (`s7-identify`) is the one case today: Siemens publishes the
module identification lists it reads ("System Software for S7-300/400 System and
Standard Functions", the lists W#16#xy11 and W#16#xy1C) but not the S7 communication messages around them,
which were learnt from the protocol description of Apache PLC4X
(https://github.com/apache/plc4x, Apache License 2.0). The probe's `Spec` names both.
