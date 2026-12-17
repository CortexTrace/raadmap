#!/bin/sh
# Prepares what a release build packages beside the program and cannot take
# from the repository as it stands. GoReleaser runs it before it builds
# (.goreleaser.yaml, "before"); it can be run by hand from the top of the
# repository. Everything it writes goes under build/, which git ignores.
#
#   build/licences/  the licence papers of everything compiled into the
#                    program, one folder to a module and one for Go itself.
#                    The BSD-3-Clause licences among them ask for their text
#                    with every copy of a program that contains the code.
#   build/man/       the manual page, compressed as packages install it.
set -eu

out=build
rm -rf "$out"
mkdir -p "$out/licences" "$out/man"

# The papers a module may carry at its top. The first line names the ones
# that are a licence: a module must have one of them.
licences="LICENSE LICENSE.txt LICENSE.md COPYING"
others="NOTICE NOTICE.txt PATENTS AUTHORS"

# copy_papers FROM TO copies every paper found in FROM into TO, and fails
# when FROM holds no licence.
copy_papers() {
    from=$1
    to=$2
    licensed=0
    mkdir -p "$to"
    for paper in $licences $others; do
        if [ -f "$from/$paper" ]; then
            cp "$from/$paper" "$to/$paper"
            chmod 644 "$to/$paper"
            case " $licences " in *" $paper "*) licensed=1 ;; esac
        fi
    done
    if [ "$licensed" -eq 0 ]; then
        echo "prepare: $from holds no licence" >&2
        exit 1
    fi
}

# Every module compiled into the program, the program's own aside. The list
# is asked of Go, never written here, so a module added to go.mod is
# packaged with its licence without anyone remembering to.
own=$(go list -m)
go list -deps -f '{{with .Module}}{{.Path}} {{.Dir}}{{end}}' ./cmd/raadmap | sort -u |
while read -r module dir; do
    if [ "$module" = "$own" ]; then
        continue
    fi
    copy_papers "$dir" "$out/licences/$module"
done

# Go's own library and runtime are compiled in as well. Go keeps its papers
# at the top of its tree; some packagers of Go move the licence one folder
# up, so that folder is read when the tree itself has none. It is taken
# only when it is Go's own licence.
goroot=$(go env GOROOT)
if [ ! -f "$goroot/LICENSE" ] && grep -q "The Go Authors" "$goroot/../LICENSE" 2>/dev/null; then
    mkdir -p "$out/licences/go"
    cp "$goroot/../LICENSE" "$out/licences/go/LICENSE"
    chmod 644 "$out/licences/go/LICENSE"
    if [ -f "$goroot/PATENTS" ]; then
        cp "$goroot/PATENTS" "$out/licences/go/PATENTS"
        chmod 644 "$out/licences/go/PATENTS"
    fi
else
    copy_papers "$goroot" "$out/licences/go"
fi

# -n leaves the time and the name out of the compressed file, so the same
# page always gives the same bytes.
gzip -n -9 -c packaging/man/raadmap.1 > "$out/man/raadmap.1.gz"

# Every folder can be entered and every file read by anyone, whatever the
# settings of the account that builds; and everything carries the time of
# the commit, so that the same commit gives the same packages. Outside a
# git checkout the times are left as they are.
find "$out" -type d -exec chmod 755 {} +
find "$out" -type f -exec chmod 644 {} +
stamp=$(git log -1 --format=%cd --date=format-local:%Y%m%d%H%M.%S 2>/dev/null || true)
if [ -n "$stamp" ]; then
    find "$out" -exec touch -t "$stamp" {} +
fi

echo "prepare: wrote $(find "$out" -type f | wc -l | tr -d ' ') files under $out/"
