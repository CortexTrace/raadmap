#!/bin/sh
# Tests install.sh: what it says when ssh-keygen is too old to check a
# signature, what it does when another program is already called by the
# short name, that its removal takes RaadMap's files alone, and that a
# version asked for is the version installed.
#
#   sh packaging/test/install_sh_test.sh [RELEASE]
#
# RELEASE is a folder that holds a signed release: the archives, SHA256SUMS
# and SHA256SUMS.sig, as "goreleaser release --snapshot" leaves them in
# dist/ when it signs. Without it the tests build a release of their own,
# with a stand-in program, sign it with a key made for the run and thrown
# away after it, and install it with a copy of install.sh that differs only
# in the release key. That needs an ssh-keygen that signs (OpenSSH 8.1 or
# later); without one, and with no RELEASE, only the tests that need no
# release run. Everything is installed under a temporary folder, with no
# administrator rights, and removed at the end.
#
# It ends with status 0 when every test passed and 1 otherwise.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
script=$root/install.sh
release=${1:-}
failures=0

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

# pass NAME and fail NAME record one test.
pass() {
    printf 'ok    %s\n' "$1"
}

fail() {
    printf 'FAIL  %s\n' "$1"
    failures=$((failures + 1))
}

# expect NAME COMMAND... passes when the command succeeds.
expect() {
    name=$1
    shift
    if "$@"; then pass "$name"; else fail "$name"; fi
}

# refuse NAME COMMAND... passes when the command fails.
refuse() {
    name=$1
    shift
    if "$@"; then fail "$name"; else pass "$name"; fi
}

# says FILE WORDS reports whether FILE holds WORDS.
says() {
    grep -q -- "$2" "$1"
}

# there FILE reports whether FILE exists, a link that points nowhere
# included.
there() {
    [ -e "$1" ] || [ -L "$1" ]
}

# other_program FILE writes a program that is not RaadMap.
other_program() {
    mkdir -p "$(dirname "$1")"
    printf '#!/bin/sh\necho "another program"\n' > "$1"
    chmod 755 "$1"
}

# An ssh-keygen older than OpenSSH 8.1 does not know -Y. A stand-in that
# answers as one does is put first on the PATH.
old=$work/old-openssh
mkdir "$old"
cat > "$old/ssh-keygen" <<'STAND_IN'
#!/bin/sh
echo "unknown option -- Y" >&2
echo "usage: ssh-keygen [-q] [-b bits] [-t dsa | ecdsa | ed25519 | rsa]" >&2
exit 1
STAND_IN
printf '#!/bin/sh\necho "OpenSSH_7.7p1, OpenSSL 1.0.2k" >&2\n' > "$old/ssh"
chmod 755 "$old/ssh-keygen" "$old/ssh"

# What the script printed last is kept in $said.
said=$work/said

# install_with_old_openssh runs the script with the stand-in first on the
# PATH.
install_with_old_openssh() {
    env PATH="$old:$PATH" sh "$script" --prefix "$work/never" --from "file://$work/no-release" > "$said" 2>&1
}

refuse "an old ssh-keygen stops the install" install_with_old_openssh
expect "it is called too old" says "$said" "ssh-keygen is too old to check the release's signature"
expect "the version found is named" says "$said" "this system has OpenSSH_7.7p1"
expect "upgrading is offered" says "$said" "Upgrade OpenSSH to 8.1 or later"
expect "the check by hand is offered" says "$said" "Check a download by hand"
expect "the fingerprint is given" says "$said" "SHA256:9mGM2gNaMl9aB2G2IvtOfx0kyo7N7b/NWS1XabLB790"
refuse "the release is not called unsigned" says "$said" "REFUSED"
refuse "nothing was installed" there "$work/never"

# The release's words for this system and processor, as install.sh has
# them.
case "$(uname -s)" in
    Linux) system=linux ;;
    Darwin) system=darwin ;;
    FreeBSD) system=freebsd ;;
    *) system=unknown ;;
esac
case "$(uname -m)" in
    x86_64 | amd64) machine=amd64 ;;
    aarch64 | arm64) machine=arm64 ;;
    *) machine=unknown ;;
esac

# sha256_of FILE prints the SHA-256 checksum of FILE in hexadecimal.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        sha256 -q "$1"
    fi
}

# A key made for this run signs the test releases, and a copy of the
# script that trusts that key alone installs them. It is made only when
# this ssh-keygen can sign.
key=$work/key
tested=$work/install.sh
signs=no
if ssh-keygen -q -t ed25519 -N '' -C 'raadmap test' -f "$key" >/dev/null 2>&1; then
    echo probe > "$work/probe"
    if ssh-keygen -Y sign -q -f "$key" -n raadmap-release "$work/probe" >/dev/null 2>&1; then
        signs=yes
        test_key=$(cut -d' ' -f1,2 "$key.pub")
        sed "s|^RELEASE_KEY=.*|RELEASE_KEY=\"$test_key\"|" "$script" > "$tested"
        expect "the copy under test differs from install.sh in the release key alone" \
            [ "$(diff "$script" "$tested" | grep -c '^[<>]')" -eq 2 ]
    fi
fi

# fake_release DIR VERSION writes into DIR a release of that version for
# this system, signed with the key of this run: an archive with a stand-in
# program that carries the words RaadMap's files carry, the manual page and
# the completions, and the signed checksum file. A second version written
# into the same DIR is added to the checksum file, which is signed again.
fake_release() {
    stage=$work/stage-$2
    rm -rf "$stage"
    mkdir -p "$stage/man" "$stage/completions" "$1"
    {
        echo '#!/bin/sh'
        echo "# Generated from RaadMap's option table by \"raadmap man\" (a stand-in)."
        echo "echo 'raadmap $2'"
    } > "$stage/raadmap"
    chmod 755 "$stage/raadmap"
    cp "$root/packaging/man/raadmap.1" "$stage/man/"
    cp "$root/packaging/completions/"* "$stage/completions/"
    archive=raadmap_$2_${system}_$machine.tar.gz
    (cd "$stage" && tar -czf "$1/$archive" .)
    printf '%s  %s\n' "$(sha256_of "$1/$archive")" "$archive" >> "$1/SHA256SUMS"
    rm -f "$1/SHA256SUMS.sig"
    ssh-keygen -Y sign -q -f "$key" -n raadmap-release "$1/SHA256SUMS" >/dev/null 2>&1
}

if [ -n "$release" ]; then
    release=$(cd "$release" && pwd)
    tested=$script
elif [ "$signs" = yes ]; then
    release=$work/release
    fake_release "$release" 0.1.0
else
    echo "skip  the tests that install need a signed release, or an ssh-keygen that signs"
    [ "$failures" -eq 0 ] || { echo "$failures failed"; exit 1; }
    echo "every test that ran passed"
    exit 0
fi

# short_name_files PREFIX prints every file under PREFIX that the short
# name would be found by.
short_name_files() {
    find "$1" \( -name raad -o -name 'raad.*' \) -print
}

# install_into PREFIX PATH runs the script with that PATH.
install_into() {
    env PATH="$2" sh "$tested" --prefix "$1" --from "file://$release" > "$said" 2>&1
}

# uninstall_from PREFIX runs the script to remove what it installed.
uninstall_from() {
    sh "$tested" --prefix "$1" --uninstall > "$said" 2>&1
}

# With no other program of that name, the short name is installed whole.
clean=$work/clean
expect "a sound release installs" install_into "$clean" "$PATH"
expect "the short name runs the program" sh -c "\"$clean/bin/raad\" --version | grep -q '^raadmap '"
expect "the manual has the short name" there "$clean/share/man/man1/raad.1"
expect "bash completes the short name" there "$clean/share/bash-completion/completions/raad"
expect "fish completes the short name" there "$clean/share/fish/vendor_completions.d/raad.fish"

# Installing again over itself keeps the short name: its own link is not
# another program.
expect "installing again succeeds" install_into "$clean" "$clean/bin:$PATH"
expect "the short name is still there" there "$clean/bin/raad"
refuse "its own link is not called another program" says "$said" "Another program"

# Another program of that name elsewhere on the PATH: found on an install
# over the first, everything of the short name is taken away again.
other_program "$work/elsewhere/raad"
expect "installing beside another raad on the PATH succeeds" install_into "$clean" "$work/elsewhere:$PATH"
expect "it says where the other program is" says "$said" "Another program called \"raad\" is on this system: $work/elsewhere/raad"
expect "it says the short name was not installed" says "$said" "The short name was not installed"
expect "nothing of the short name is left under the prefix" [ -z "$(short_name_files "$clean")" ]
expect "the program is still installed" sh -c "\"$clean/bin/raadmap\" --version | grep -q '^raadmap '"
expect "the other program was left alone" sh -c "\"$work/elsewhere/raad\" | grep -q 'another program'"

# The same on a first install into a fresh prefix.
fresh=$work/fresh
expect "a first install beside another raad on the PATH succeeds" install_into "$fresh" "$PATH:$work/elsewhere"
expect "nothing of the short name is installed" [ -z "$(short_name_files "$fresh")" ]
expect "the manual of the program is installed" there "$fresh/share/man/man1/raadmap.1"
refuse "it does not tell the reader to type the short name" says "$said" "or \"raad\""

# Another program of that name in the folder being installed into.
inside=$work/inside
other_program "$inside/bin/raad"
expect "installing into a folder that holds another raad succeeds" install_into "$inside" "$PATH"
expect "it says where the other program is" says "$said" "Another program called \"raad\" is on this system: $inside/bin/raad"
expect "the other program was left alone" sh -c "\"$inside/bin/raad\" | grep -q 'another program'"
expect "no manual, no completion for the short name" [ "$(short_name_files "$inside")" = "$inside/bin/raad" ]

# Uninstalling leaves the other program and nothing of RaadMap.
expect "uninstalling succeeds" uninstall_from "$inside"
expect "only the other program is left" [ "$(find "$inside" -type f -o -type l)" = "$inside/bin/raad" ]
expect "uninstalling the clean prefix succeeds" uninstall_from "$clean"
expect "nothing is left under it" [ -z "$(find "$clean" -type f -o -type l)" ]

# A packaged short name is a link to a link: Homebrew's bin/raad
# points into its Cellar, at a link that points at the program. That is
# RaadMap, and not another program.
cellar=$work/brew/Cellar/raadmap/1.0/bin
mkdir -p "$cellar" "$work/brew/bin"
printf '#!/bin/sh\necho "raadmap from a package"\n' > "$cellar/raadmap"
chmod 755 "$cellar/raadmap"
ln -s raadmap "$cellar/raad"
ln -s ../Cellar/raadmap/1.0/bin/raad "$work/brew/bin/raad"
linked=$work/linked
expect "installing beside a packaged RaadMap succeeds" install_into "$linked" "$work/brew/bin:$PATH"
refuse "a link to a link to RaadMap is not called another program" says "$said" "Another program"
expect "the short name is installed beside it" there "$linked/bin/raad"

# fish reads the folder under a prefix only where fish itself says so. A
# stand-in fish answers as the real one does when asked for its folders.
# stand_in_fish DIR FOLDER... writes a fish into DIR that reads the
# folders named, keeps DIR/etc for the system and DIR/own for the user.
# Like the real fish, it also reads the fish folder of every data folder
# XDG_DATA_DIRS names, which a desktop session sets and an ssh session or
# a console does not.
stand_in_fish() {
    fish_bin=$1
    shift
    mkdir -p "$fish_bin"
    {
        echo '#!/bin/sh'
        # The dollar signs are the stand-in's own, so the lines are quoted
        # whole.
        # shellcheck disable=SC2016
        echo 'old_ifs=$IFS; IFS=:'
        # shellcheck disable=SC2016
        echo 'for data in ${XDG_DATA_DIRS:-}; do [ -n "$data" ] && echo "reads $data/fish/vendor_completions.d"; done'
        # shellcheck disable=SC2016
        echo 'IFS=$old_ifs'
        for folder in "$@" "$fish_bin/etc/completions" "$fish_bin/own/completions"; do
            echo "echo 'reads $folder'"
        done
        echo "echo 'system $fish_bin/etc/completions'"
        echo "echo 'own $fish_bin/own/completions'"
    } > "$fish_bin/fish"
    chmod 755 "$fish_bin/fish"
}

# install_as_user HOME PATH installs with --user for a user whose home is
# HOME.
install_as_user() {
    env HOME="$1" PATH="$2" sh "$tested" --user --from "file://$release" > "$said" 2>&1
}

# uninstall_as_user HOME PATH removes what --user installed.
uninstall_as_user() {
    env HOME="$1" PATH="$2" sh "$tested" --user --uninstall > "$said" 2>&1
}

# A fish that reads the user's share folder gets its completions there.
reader=$work/reader
mkdir "$reader"
stand_in_fish "$work/fish-reads" "$reader/.local/share/fish/vendor_completions.d"
expect "a --user install beside a fish that reads ~/.local succeeds" install_as_user "$reader" "$work/fish-reads:$PATH"
expect "its fish completions are under ~/.local" there "$reader/.local/share/fish/vendor_completions.d/raadmap.fish"
expect "and for the short name" there "$reader/.local/share/fish/vendor_completions.d/raad.fish"

# A fish that does not read it gets them in the user's own folder.
stranger=$work/stranger
mkdir "$stranger"
stand_in_fish "$work/fish-reads-not" "/somewhere/else"
expect "a --user install beside a fish that does not read ~/.local succeeds" install_as_user "$stranger" "$work/fish-reads-not:$PATH"
expect "its fish completions are in the folder fish names as the user's own" there "$work/fish-reads-not/own/completions/raadmap.fish"
expect "and for the short name" there "$work/fish-reads-not/own/completions/raad.fish"
refuse "none is left where fish does not look" there "$stranger/.local/share/fish/vendor_completions.d/raadmap.fish"
expect "uninstalling for that user succeeds" uninstall_as_user "$stranger" "$work/fish-reads-not:$PATH"
expect "the fish completions are gone from the user's own folder" [ -z "$(find "$work/fish-reads-not/own" -type f)" ]
expect "and nothing of RaadMap is left in the home" [ -z "$(find "$stranger" -type f -o -type l)" ]

# A file of that name that is not RaadMap's is left alone.
mkdir -p "$stranger/.local/share/fish/vendor_completions.d"
echo "complete -c other" > "$work/fish-reads-not/own/completions/raad.fish"
expect "installing over a foreign fish completion succeeds" install_as_user "$stranger" "$work/fish-reads-not:$PATH"
expect "the foreign completion was left alone" says "$work/fish-reads-not/own/completions/raad.fish" "complete -c other"

# A desktop session's XDG_DATA_DIRS may name the user's share folder, and
# its fish then reads the fish folder there; the fish of an ssh session or
# a console does not. The script asks fish with the variable taken out of
# the way, so it never chooses a folder only a desktop session's fish
# reads.
install_from_desktop() {
    env HOME="$1" PATH="$2" XDG_DATA_DIRS="$1/.local/share:/usr/share" sh "$tested" --user --from "file://$release" > "$said" 2>&1
}
desktop=$work/desktop
mkdir "$desktop"
stand_in_fish "$work/fish-desktop" "/somewhere/else"
expect "the stand-in fish reads the folders XDG_DATA_DIRS names" \
    sh -c "XDG_DATA_DIRS=/data '$work/fish-desktop/fish' | grep -qx 'reads /data/fish/vendor_completions.d'"
expect "a --user install from a desktop session succeeds" install_from_desktop "$desktop" "$work/fish-desktop:$PATH"
expect "its fish completions are where fish reads in every session" there "$work/fish-desktop/own/completions/raadmap.fish"
refuse "none is put where only a desktop session's fish looks" there "$desktop/.local/share/fish/vendor_completions.d/raadmap.fish"

# Removal looks in every folder a run may have used, so the completions
# are removed even when fish's answer has changed since the install.
moved=$work/moved
mkdir "$moved"
stand_in_fish "$work/fish-before" "$moved/.local/share/fish/vendor_completions.d"
expect "a --user install beside a fish that reads ~/.local succeeds" install_as_user "$moved" "$work/fish-before:$PATH"
expect "its fish completions are under ~/.local" there "$moved/.local/share/fish/vendor_completions.d/raadmap.fish"
expect "uninstalling beside a fish that no longer reads ~/.local succeeds" uninstall_as_user "$moved" "$work/fish-reads-not:$PATH"
expect "the completions under ~/.local are gone all the same" [ -z "$(find "$moved/.local/share/fish" -type f)" ]

# A prefix named with --prefix is kept to, whatever fish reads.
named=$work/named
expect "an install under a named prefix succeeds" install_into "$named" "$work/fish-reads-not:$PATH"
expect "its fish completions stay under the prefix" there "$named/share/fish/vendor_completions.d/raadmap.fish"

# The removal takes RaadMap's files alone. A package manager's links into
# its own folder, and a completion of the same name from elsewhere, are
# left where they are, and named.
packaged=$work/packaged
cellar=$packaged/Cellar/raadmap/0.1.0
mkdir -p "$cellar/bin" "$cellar/share/man/man1" "$packaged/bin" "$packaged/share/man/man1" \
    "$packaged/share/zsh/site-functions"
printf '#!/bin/sh\n# Generated from RaadMap'"'"'s option table by a package.\necho "raadmap from a package"\n' > "$cellar/bin/raadmap"
chmod 755 "$cellar/bin/raadmap"
cp "$root/packaging/man/raadmap.1" "$cellar/share/man/man1/"
ln -s ../Cellar/raadmap/0.1.0/bin/raadmap "$packaged/bin/raadmap"
ln -s ../../../Cellar/raadmap/0.1.0/share/man/man1/raadmap.1 "$packaged/share/man/man1/raadmap.1"
echo "#compdef raadmap" > "$packaged/share/zsh/site-functions/_raadmap"
# what_is_there PREFIX lists every file and link under PREFIX, with what
# each link points at.
what_is_there() {
    find "$1" \( -type f -o -type l \) -print | sort | while read -r found; do
        if [ -L "$found" ]; then printf '%s -> %s\n' "$found" "$(readlink "$found")"; else printf '%s\n' "$found"; fi
    done
}
before=$(what_is_there "$packaged")
expect "uninstalling beside a package's links succeeds" uninstall_from "$packaged"
expect "the package's links and the other completion are left as they were" [ "$(what_is_there "$packaged")" = "$before" ]
expect "it names what it left alone" says "$said" "left alone: $packaged/bin/raadmap is not RaadMap's"
expect "and the other completion" says "$said" "left alone: $packaged/share/zsh/site-functions/_raadmap is not RaadMap's"

# Installing there is refused before anything is downloaded, since the
# program's name is the package's.
refuse "installing over a package's link to the program is refused" install_into "$packaged" "$PATH"
expect "it says why" says "$said" "$packaged/bin/raadmap already exists and is not RaadMap"
expect "the package's files are as they were" [ "$(what_is_there "$packaged")" = "$before" ]

# A completion of the same name from elsewhere is left alone by the
# install too, and RaadMap's other files go in beside it and come out again.
beside=$work/beside
mkdir -p "$beside/share/zsh/site-functions"
echo "#compdef raadmap" > "$beside/share/zsh/site-functions/_raadmap"
expect "installing beside another _raadmap succeeds" install_into "$beside" "$PATH"
expect "it says it left the other completion alone" says "$said" "left alone: $beside/share/zsh/site-functions/_raadmap already exists"
expect "the program is installed" there "$beside/bin/raadmap"
expect "uninstalling it succeeds" uninstall_from "$beside"
expect "only the other completion is left" [ "$(find "$beside" -type f -o -type l)" = "$beside/share/zsh/site-functions/_raadmap" ]

# A version asked for is the version installed. These tests need releases
# of particular versions, so they run with releases of this run's own.
if [ "$signs" = yes ]; then
    # install_version PREFIX FROM VERSION installs the release of that
    # version from the folder FROM with the copy that trusts this run's key.
    install_version() {
        sh "$work/install.sh" --prefix "$1" --from "file://$2" ${3:+--version "$3"} > "$said" 2>&1
    }
    older=$work/older
    fake_release "$older" 0.0.9
    refuse "a mirror that serves an older signed release for --version 0.1.0 is refused" \
        install_version "$work/pinned" "$older" 0.1.0
    expect "it says the release is not the version asked for" says "$said" "is not version 0.1.0"
    refuse "nothing was installed" there "$work/pinned"
    expect "asking for the version the mirror holds installs it" install_version "$work/pinned" "$older" 0.0.9
    expect "the version is printed before the install" \
        awk '/^The release is RaadMap 0[.]0[.]9[.]$/ { named = NR } /^Installing RaadMap 0[.]0[.]9 under/ { began = NR }
            END { exit !(named && began && named < began) }' "$said"
    expect "the program installed is that version" sh -c "\"$work/pinned/bin/raadmap\" | grep -qx 'raadmap 0.0.9'"
    expect "with no version asked for, the version is printed all the same" install_version "$work/latest" "$older"
    expect "it names the version found" says "$said" "The release is RaadMap 0.0.9."

    # A checksum file that lists two versions for this system names the
    # one asked for, and with none asked for the script does not guess.
    both=$work/both
    fake_release "$both" 0.0.9
    fake_release "$both" 0.1.0
    refuse "a release that lists two versions is refused with no --version" install_version "$work/unasked" "$both"
    expect "it asks for --version" says "$said" "name the one to install with --version"
    expect "with --version it installs that one" install_version "$work/asked" "$both" 0.0.9
    expect "and that one is installed" sh -c "\"$work/asked/bin/raadmap\" | grep -qx 'raadmap 0.0.9'"
    refuse "a version that is not a plain version is refused" install_version "$work/odd" "$both" "0.1.0/../0.0.9"
    refuse "and nothing was installed" there "$work/odd"
fi

[ "$failures" -eq 0 ] || { echo "$failures failed"; exit 1; }
echo "every test passed"
