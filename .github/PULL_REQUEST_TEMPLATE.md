<!--
Thank you. Read CONTRIBUTING.md first if you have not. A vulnerability in
RaadMap is never fixed in a public pull request before it has been reported
privately: see SECURITY.md.
-->

## What this changes

<!-- What the change does, and why. Link the issue it answers. -->

## Where the knowledge came from

<!-- For a fingerprint or a probe: your own observation (which image and
digest), an RFC (which), or vendor documentation (which page). For a fix or a
feature: say "not applicable". -->

## Checklist

**Checks**, each run on this branch:

- [ ] `gofmt -l .` prints nothing.
- [ ] `go vet ./...` passes.
- [ ] `go test ./...` passes.
- [ ] `go test -race ./...` passes.
- [ ] There is a test that fails without this change, or the change needs
      none (say why above).

**Documentation:**

- [ ] The pages that describe what I changed are updated, generated blocks
      regenerated, and `CHANGELOG.md` has a line under "Unreleased" if a user
      will notice the change.

**Scope:**

- [ ] Every probe I added or changed is a request an ordinary client sends: it
      offers no credential, changes nothing on the server and is not built to
      stress or crash a service.
- [ ] Nothing here helps a scan hide, and no default is less gentle than it
      was.
- [ ] Text taken from a scanned service is bounded and cleaned before it is
      stored or printed.

**Clean room.** I attest, in my own name, that:

- [ ] I have read the clean-room rule in `CONTRIBUTING.md` and this
      contribution follows it.
- [ ] Nothing in this contribution was copied, translated, paraphrased or
      recalled from another scanner's or fingerprinting tool's source code,
      probe or fingerprint data, scripts or manual, nor from any software
      under the GPL, the AGPL, the LGPL or another licence the rule excludes.
- [ ] Every fingerprint I added carries a `source` that says where its
      knowledge came from, and every observation is of a service I ran myself
      with `tools/observe`.
- [ ] I have checked every line of this contribution against the rule myself.

**Sign-off:**

- [ ] Every commit carries a `Signed-off-by` line (`git commit -s`), by which
      I certify the Developer Certificate of Origin 1.1, which is in the file
      `DCO`.
