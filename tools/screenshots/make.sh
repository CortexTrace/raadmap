#!/bin/sh
# Makes the pictures of a terminal that the documentation shows
# (docs/images), from fresh runs of RaadMap.
#
#   tools/screenshots/make.sh
#
# Each picture is a real run: a test of the command (cmd/raadmap,
# pictures_test.go) scans the stand-in services of the documentation's
# laboratory on this machine's loopback address, with the program's streams
# taken for terminals, and writes what the terminal was sent. render.mjs
# then writes each of those transcripts into a terminal emulator, on a dark
# theme and on a light one, and photographs it. Nothing leaves this machine
# but the download of the two packages below, the first time.
#
# Needs Go, Node.js with npm, and a Chromium browser: either the one
# "npx playwright-core install chromium-headless-shell" downloads, or any
# other, named in RAADMAP_BROWSER. The packages are development tools of
# this script alone; nothing of them is part of RaadMap.
#
# RAADMAP_SCREENSHOT_WORK names a folder to keep the downloads and the
# transcripts in between runs; without it a temporary one is used.
set -eu

# The packages render.mjs uses, at the versions the pictures were made with:
# the terminal emulator (MIT) and the library that drives the browser
# (Apache-2.0).
emulator="@xterm/xterm@6.0.0"
driver="playwright-core@1.66.0"

root=$(cd "$(dirname "$0")/../.." && pwd)
work=${RAADMAP_SCREENSHOT_WORK:-$(mktemp -d)}
mkdir -p "$work/transcripts"

# The runs. The times in a report are printed in UTC, so a picture does not
# say where it was made.
(cd "$root" && TZ=UTC RAADMAP_WRITE_TRANSCRIPTS="$work/transcripts" \
	go test -count=1 -run 'TestThePicturedRunsAreColouredAndNameNoOne' ./cmd/raadmap)

# The packages, into the work folder and never into the repository.
if [ ! -f "$work/package.json" ]; then
	printf '{"private": true}\n' >"$work/package.json"
fi
(cd "$work" && npm install --no-save --no-audit --no-fund "$emulator" "$driver")

node "$root/tools/screenshots/render.mjs" "$work" "$root/docs/images"

# The record of the runs the pictures show, written only once they are
# drawn. The test of the pictures compares it with fresh runs and fails
# when a picture is older than the output it shows.
cp "$work/transcripts/transcripts.sha256" "$root/docs/images/transcripts.sha256"
