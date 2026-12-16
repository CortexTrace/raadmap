---
name: Fingerprint request
about: RaadMap did not identify a service, or named it wrongly or without its version
title: 'fingerprint: '
labels: fingerprint
assignees: ''
---

<!--
The clean-room rule (CONTRIBUTING.md) governs everything in the fingerprint
database, and it governs this issue too:

- Send only an observation of a service YOU RUN YOURSELF, made with
  RaadMap's own collector, tools/observe.
- NEVER paste output, probes, signatures or match lines from another scanner
  or fingerprinting tool, nor a link to a page that quotes them. An issue that
  contains them is closed and the text removed, because nobody who reads it
  could then write the fingerprint.
- You may say that another tool names the service. Say only which product and
  version it names, never how.
-->

## The service

- Product:
- Version, as the product itself reports it:
- Image you ran, with its digest (`repository:tag@sha256:...`), or how you installed it:
- Port and protocol:
- The product's licence, if you know it:

## What RaadMap reports today

<!-- For example "unknown", "HTTP server", the product without its version, or
the wrong product. -->

## Your observation

<!-- Run the collector against the service on your own machine and attach or
paste the observation file it writes. docs/DATABASE.md, "Adding a fingerprint
with the collector", explains every flag and gives the command to run
(go run ./tools/observe, with the image, a name, the port, the family, the
command that prints the version and the file to write).

The collector binds the service to 127.0.0.1 only, removes the container when
it finishes, and masks private addresses in the answers. Paste the file
between two lines of three backticks so it keeps its shape. -->

## Where the product documents what it answers

<!-- Optional. A link to the product's own documentation or to a published
standard that describes the answer: a header it sets, a version address it
documents as public. Never a link to another scanner. -->

## Checklist

- [ ] I ran this service myself; the observation is of my own instance.
- [ ] The observation was made with `tools/observe`.
- [ ] Nothing in this issue comes from another scanner's code, data, scripts,
      output or manual.
- [ ] I would like to add the fingerprint myself (CONTRIBUTING.md says how).
