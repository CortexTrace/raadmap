---
name: Bug report
about: RaadMap did something wrong, or said something that is not true
title: ''
labels: bug
assignees: ''
---

<!--
Before you write:

- A vulnerability in RaadMap itself is NOT reported here. Follow SECURITY.md.
- Do not paste scan results of systems you are not authorised to share. Cut
  the output down to the lines that show the fault and replace real addresses
  and host names (127.0.0.1 and example.test will do).
- A service RaadMap did not identify is a fingerprint request, not a bug.
-->

## What happened

<!-- One or two sentences. -->

## What you expected

## How to reproduce it

<!-- The exact command line, against 127.0.0.1 where you can. If the fault
needs a particular service, name the product, its version and the image you
ran it from. -->

```sh
raadmap ...
```

## What RaadMap printed

<!-- The lines that show the fault, cut down and with real addresses and names
replaced, pasted between two lines of three backticks so they keep their
shape. Add -v for more detail, or -oJ - for the exact values. -->

## Your set-up

- RaadMap version (`raadmap --version`) and the commit you built from:
- Operating system and architecture:
- Go version (`go version`):

## Checklist

- [ ] This is not a security vulnerability in RaadMap.
- [ ] Nothing here comes from a system I am not authorised to share.
- [ ] I searched the open issues for the same fault.
