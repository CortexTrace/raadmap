package main

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/cortextrace/raadmap/internal/cli"
	"github.com/cortextrace/raadmap/internal/completion"
	"github.com/cortextrace/raadmap/internal/manual"
)

// TestTheCompletionCommandPrintsEachShellsScript runs "raadmap completion"
// for every shell and expects the script of that shell, whole.
func TestTheCompletionCommandPrintsEachShellsScript(t *testing.T) {
	for _, shell := range completion.Shells() {
		want, err := completion.Script(shell)
		if err != nil {
			t.Fatal(err)
		}
		if got := raadmap("", completionCommand, shell); got.code != exitOK || got.stdout != want || got.stderr != "" {
			t.Errorf("completion %s exited %d and did not print the script alone (standard error: %q)", shell, got.code, got.stderr)
		}
	}
}

// TestTheManCommandPrintsTheManualPage runs "raadmap man" and expects the
// manual page, whole.
func TestTheManCommandPrintsTheManualPage(t *testing.T) {
	if got := raadmap("", manualCommand); got.code != exitOK || got.stdout != manual.Page() || got.stderr != "" {
		t.Errorf("man exited %d and did not print the page alone (standard error: %q)", got.code, got.stderr)
	}
}

// TestAWrongUseOfTheTwoCommandsIsAUsageError checks that each command says
// what it takes and prints nothing on standard output.
func TestAWrongUseOfTheTwoCommandsIsAUsageError(t *testing.T) {
	for _, args := range [][]string{
		{completionCommand},
		{completionCommand, "tcsh"},
		{completionCommand, completion.Bash, completion.Zsh},
		{manualCommand, "page"},
	} {
		got := raadmap("", args...)
		if got.code != exitUsage || got.stdout != "" || !strings.HasPrefix(got.stderr, programName+": ") {
			t.Errorf("%v exited %d with output %q and message %q; want a usage error and no output", args, got.code, got.stdout, got.stderr)
		}
	}
}

// TestTheScriptsOfferOnlyCommandsTheProgramHas holds the commands a
// completion script offers to the program: each first word must print its
// own help, and that help must list every word the scripts offer after it.
func TestTheScriptsOfferOnlyCommandsTheProgramHas(t *testing.T) {
	for _, command := range completion.Commands() {
		help := raadmap("", command.Name, "help")
		if help.code != exitOK {
			t.Errorf("%s help exited %d", command.Name, help.code)
			continue
		}
		for _, sub := range command.Sub {
			if !strings.Contains(help.stdout+help.stderr, "\n  "+sub+" ") {
				t.Errorf("the scripts offer %q after %q, and its help lists no such command", sub, command.Name)
			}
		}
	}
}

// TestEveryCopyOfTheReleaseKeyIsTheSameKey holds the places the public
// half of the release key is written to the file ssh-keygen wrote: the
// list the signature check reads and the two install scripts. A copy that
// drifted would refuse every sound release, or check against a key nobody
// holds.
func TestEveryCopyOfTheReleaseKeyIsTheSameKey(t *testing.T) {
	fields := strings.Fields(readPaper(t, "packaging/release-key/raadmap-release.pub"))
	if len(fields) < 2 {
		t.Fatal("the public key file does not hold a key type and a key")
	}
	key := fields[0] + " " + fields[1]
	for _, name := range []string{"packaging/release-key/allowed_signers", "install.sh", "install.ps1"} {
		if !strings.Contains(readPaper(t, name), key) {
			t.Errorf("%s does not carry the release key of packaging/release-key/raadmap-release.pub", name)
		}
	}
}

// TestTheFingerprintShownIsTheReleaseKeys holds the fingerprint the
// install scripts and the packaging page show a reader to the key itself.
// It is worked out here as ssh-keygen does: the SHA-256 checksum of the
// key, in base64 without padding. A reader told to compare against a
// fingerprint of another key would turn a sound release away.
func TestTheFingerprintShownIsTheReleaseKeys(t *testing.T) {
	fields := strings.Fields(readPaper(t, "packaging/release-key/raadmap-release.pub"))
	if len(fields) < 2 {
		t.Fatal("the public key file does not hold a key type and a key")
	}
	key, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		t.Fatalf("the public key is not base64: %v", err)
	}
	sum := sha256.Sum256(key)
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	for _, name := range []string{"install.sh", "install.ps1", "docs/PACKAGING.md"} {
		if !strings.Contains(readPaper(t, name), fingerprint) {
			t.Errorf("%s does not show the fingerprint of the release key, %s", name, fingerprint)
		}
	}
}

// TestNoPrivateKeyIsInTheRepository reads every file of the tree for the
// line that opens a private key.
func TestNoPrivateKeyIsInTheRepository(t *testing.T) {
	// The mark is built from two parts so that this file does not hold it.
	mark := "PRIVATE " + "KEY-----"
	for _, name := range treeFiles(t, repositoryRoot) {
		if strings.Contains(readPaper(t, name), mark) {
			t.Errorf("%s holds a private key", name)
		}
	}
}

// TestTheShortNameIsOneNameEverywhere holds the files that install the
// short name to the name the program states (cli.ShortName): the install
// scripts and the release configuration.
func TestTheShortNameIsOneNameEverywhere(t *testing.T) {
	for name, line := range map[string]string{
		"install.sh":       "SHORT_NAME=" + cli.ShortName + "\n",
		"install.ps1":      "$ShortName = '" + cli.ShortName + "'\n",
		".goreleaser.yaml": "dst: /usr/bin/" + cli.ShortName + "\n",
	} {
		if !strings.Contains(readPaper(t, name), line) {
			t.Errorf("%s does not install the short name %q (it lacks the line %q)", name, cli.ShortName, strings.TrimSpace(line))
		}
	}
	if !strings.Contains(readPaper(t, ".goreleaser.yaml"), "binary: "+cli.ShortName+"\n") {
		t.Errorf(".goreleaser.yaml builds no Windows program named %q", cli.ShortName)
	}
}

// ownMarkLines are the lines that give the install scripts the words by
// which they know a file is RaadMap's before they remove it.
var ownMarkLines = map[string]string{
	"install.sh":  `OWN_MARK="`,
	"install.ps1": `$OwnMark = "`,
}

// TestTheInstallScriptsKnowRaadMapsFilesByWordsTheyCarry holds the words
// the install scripts look for to the files RaadMap writes: the manual page
// and every completion must carry them. Words that drifted from those files
// would leave an install that could not be removed again.
func TestTheInstallScriptsKnowRaadMapsFilesByWordsTheyCarry(t *testing.T) {
	for name, opening := range ownMarkLines {
		text := readPaper(t, name)
		start := strings.Index(text, opening)
		if start < 0 {
			t.Errorf("%s has no line beginning %q", name, opening)
			continue
		}
		rest := text[start+len(opening):]
		end := strings.IndexAny(rest, "\"\n")
		if end <= 0 {
			t.Errorf("%s gives no words after %q", name, opening)
			continue
		}
		mark := rest[:end]
		if !strings.Contains(manual.Page(), mark) {
			t.Errorf("the manual page does not carry the words %s looks for, %q", name, mark)
		}
		for _, shell := range completion.Shells() {
			script, err := completion.Script(shell)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(script, mark) {
				t.Errorf("the %s completion does not carry the words %s looks for, %q", shell, name, mark)
			}
		}
	}
}
