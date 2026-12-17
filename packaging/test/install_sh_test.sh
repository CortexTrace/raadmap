#!/bin/sh
# Tests install.sh: what it says when ssh-keygen is too old to check a
# signature, and what it does when another program is already called by
# the short name.
#
#   sh packaging/test/install_sh_test.sh [RELEASE]
#
# RELEASE is a folder that holds a signed release: the archives, SHA256SUMS
# and SHA256SUMS.sig, as "goreleaser release --snapshot" leaves them in
# dist/ when it signs. Without it only the tests that need no release run.
# Everything is installed under a temporary folder, with no administrator
# rights, and removed at the end.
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

if [ -z "$release" ]; then
    echo "skip  the tests of the short name need a signed release: name its folder"
    [ "$failures" -eq 0 ] || { echo "$failures failed"; exit 1; }
    echo "every test that ran passed"
    exit 0
fi
release=$(cd "$release" && pwd)

# short_name_files PREFIX prints every file under PREFIX that the short
# name would be found by.
short_name_files() {
    find "$1" \( -name raad -o -name 'raad.*' \) -print
}

# install_into PREFIX PATH runs the script with that PATH.
install_into() {
    env PATH="$2" sh "$script" --prefix "$1" --from "file://$release" > "$said" 2>&1
}

# uninstall_from PREFIX runs the script to remove what it installed.
uninstall_from() {
    sh "$script" --prefix "$1" --uninstall > "$said" 2>&1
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
    env HOME="$1" PATH="$2" sh "$script" --user --from "file://$release" > "$said" 2>&1
}

# uninstall_as_user HOME PATH removes what --user installed.
uninstall_as_user() {
    env HOME="$1" PATH="$2" sh "$script" --user --uninstall > "$said" 2>&1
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
    env HOME="$1" PATH="$2" XDG_DATA_DIRS="$1/.local/share:/usr/share" sh "$script" --user --from "file://$release" > "$said" 2>&1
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

[ "$failures" -eq 0 ] || { echo "$failures failed"; exit 1; }
echo "every test passed"
