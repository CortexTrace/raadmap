package maker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// harness runs the "vendor" command with its surroundings replaced.
type harness struct {
	// stdout and stderr collect what the command printed.
	stdout bytes.Buffer
	stderr bytes.Buffer
	// env holds the environment variables the command sees.
	env map[string]string
	// now is the clock the command reads.
	now time.Time
	// registries are the listings an update downloads.
	registries []Registry
	// euid is the effective user id the command sees; nil means the
	// process's own.
	euid func() int
}

// run executes the command with args and returns its exit status.
func (h *harness) run(args ...string) int {
	h.stdout.Reset()
	h.stderr.Reset()
	c := command{
		stdout: &h.stdout, stderr: &h.stderr,
		getenv:     func(key string) string { return h.env[key] },
		now:        func() time.Time { return h.now },
		registries: h.registries,
		sleep:      (&noWait{}).sleep,
		euid:       h.euid,
	}
	return c.run(context.Background(), args)
}

// newHarness returns a harness whose copy lives in a fresh directory.
func newHarness(t *testing.T) (*harness, string) {
	t.Helper()
	dir := t.TempDir()
	return &harness{env: map[string]string{DirEnv: dir}, now: fixtureTime}, dir
}

func TestCommandWithNoWordsPrintsUsage(t *testing.T) {
	h, _ := newHarness(t)
	if status := h.run(); status != ExitUsage || !strings.Contains(h.stderr.String(), "Usage: raadmap vendor <command>") {
		t.Errorf("status %d, stderr %q", status, h.stderr.String())
	}
	for _, word := range []string{"help", "-h", "--help"} {
		if status := h.run(word); status != ExitOK || !strings.Contains(h.stdout.String(), "update") || h.stderr.Len() != 0 {
			t.Errorf("%s: status %d, stdout %q, stderr %q", word, status, h.stdout.String(), h.stderr.String())
		}
	}
}

func TestCommandRefusesWhatItDoesNotKnow(t *testing.T) {
	h, _ := newHarness(t)
	if status := h.run("upd\x1b[31mate"); status != ExitUsage {
		t.Errorf("an unknown command gave status %d", status)
	}
	if strings.ContainsRune(h.stderr.String(), '\x1b') {
		t.Errorf("the user's input was repeated with its escape sequence: %q", h.stderr.String())
	}
	// The flag package repeats a flag it does not know as it was typed.
	// Its message leaves through the one writer like every other line.
	if status := h.run("status", "-fast\x1b[2J"); status != ExitUsage || strings.ContainsRune(h.stderr.String(), '\x1b') ||
		!strings.Contains(h.stderr.String(), `-fast\x1b[2J`) {
		t.Errorf("an escape sequence in a mistyped flag must be written out, not echoed: status %d, %q", status, h.stderr.String())
	}
	for _, args := range [][]string{
		{"update", "-no-such-flag"},
		{"update", "extra"},
		{"status", "extra"},
		{"lookup"},
		{"lookup", "not-an-address"},
		{"lookup", "3c:22:fb:01:02:03", "192.168.1.1"},
	} {
		if status := h.run(args...); status != ExitUsage {
			t.Errorf("%v: status %d; want %d", args, status, ExitUsage)
		}
		if h.stdout.Len() != 0 {
			t.Errorf("%v: printed results before refusing: %q", args, h.stdout.String())
		}
	}
	for _, name := range []string{"update", "status", "lookup"} {
		if status := h.run(name, "-h"); status != ExitOK || !strings.Contains(h.stderr.String(), "Usage: raadmap vendor "+name) {
			t.Errorf("%s -h: status %d, stderr %q", name, status, h.stderr.String())
		}
	}
}

func TestCommandUpdateThenStatusThenLookup(t *testing.T) {
	server := newListingServer(t)
	h, dir := newHarness(t)
	h.registries = server.registries()

	if status := h.run("status"); status != ExitFailed || !strings.Contains(h.stdout.String(), `"raadmap vendor update"`) {
		t.Errorf("status with no copy: %d, %q", status, h.stdout.String())
	}
	if status := h.run("lookup", "3c:22:fb:01:02:03", "DA-A1-19-12-34-56"); status != ExitFailed {
		t.Errorf("lookup with no copy: status %d", status)
	}
	wantNoCopy := "3c:22:fb:01:02:03  universal  " + MissingNote + "\nda:a1:19:12:34:56  local      (names no maker)\n"
	if h.stdout.String() != wantNoCopy {
		t.Errorf("lookup with no copy printed:\n%s\nwant:\n%s", h.stdout.String(), wantNoCopy)
	}

	if status := h.run("update"); status != ExitOK {
		t.Fatalf("update: status %d, stderr %q", status, h.stderr.String())
	}
	if want := "Registry updated in " + dir + ": 8 blocks from 4 lists.\n"; h.stdout.String() != want {
		t.Errorf("update printed %q; want %q", h.stdout.String(), want)
	}
	for _, line := range []string{"Downloading the IEEE hardware address registries into " + dir, "  MA-L  7 blocks", "  MA-M  1 block\n", "  IAB   1 block\n"} {
		if !strings.Contains(h.stderr.String(), line) {
			t.Errorf("update progress lacks %q:\n%s", line, h.stderr.String())
		}
	}

	if status := h.run("update"); status != ExitOK || !strings.Contains(h.stdout.String(), "is up to date: downloaded 2026-12-15 09:30:00 UTC") || h.stderr.Len() != 0 {
		t.Errorf("a second update: status %d, stdout %q, stderr %q", status, h.stdout.String(), h.stderr.String())
	}
	if got := server.requests.Load(); got != 4 {
		t.Errorf("%d requests after two updates; the second should send none", got)
	}
	if status := h.run("update", "-force", "-q"); status != ExitOK || h.stderr.Len() != 0 {
		t.Errorf("update -force -q: status %d, stderr %q", status, h.stderr.String())
	}

	if status := h.run("status"); status != ExitOK {
		t.Errorf("status: %d, stderr %q", status, h.stderr.String())
	}
	for _, line := range []string{"Directory:   " + dir, "Downloaded:  2026-12-15 09:30:00 UTC", "Blocks:      8", "  MA-L       7  " + server.URL + "/large.csv"} {
		if !strings.Contains(h.stdout.String(), line) {
			t.Errorf("status lacks %q:\n%s", line, h.stdout.String())
		}
	}
	if strings.Contains(h.stdout.String(), "days old") {
		t.Errorf("a new copy was called old:\n%s", h.stdout.String())
	}
	h.now = fixtureTime.Add(StaleAfter + time.Hour)
	if h.run("status"); !strings.Contains(h.stdout.String(), "more than 90 days old") {
		t.Errorf("an old copy was not called old:\n%s", h.stdout.String())
	}

	status := h.run("lookup", "3C22.FB01.0203", "70b3d5a01001", "fc:ff:ff:00:00:01", "da:a1:19:12:34:56", "01:00:5e:00:00:fb")
	want := "3c:22:fb:01:02:03  universal  Example Maker Ltd\n" +
		"70:b3:d5:a0:10:01  universal  Small Block Studio\n" +
		"fc:ff:ff:00:00:01  universal  (not in the registry)\n" +
		"da:a1:19:12:34:56  local      (names no maker)\n" +
		"01:00:5e:00:00:fb  group      (names no maker)\n"
	if status != ExitOK || h.stdout.String() != want || h.stderr.Len() != 0 {
		t.Errorf("lookup: status %d, stderr %q, stdout:\n%s\nwant:\n%s", status, h.stderr.String(), h.stdout.String(), want)
	}
}

func TestCommandDirFlagWinsOverTheEnvironment(t *testing.T) {
	server := newListingServer(t)
	h, envDir := newHarness(t)
	h.registries = server.registries()
	flagDir := t.TempDir()
	if status := h.run("update", "-q", "-dir", flagDir); status != ExitOK {
		t.Fatalf("update -dir: status %d, stderr %q", status, h.stderr.String())
	}
	if _, err := os.Stat(filepath.Join(flagDir, CopyFile)); err != nil {
		t.Errorf("the copy is not in the directory given with -dir: %v", err)
	}
	if _, err := Load(envDir); !errors.Is(err, ErrNoCopy) {
		t.Errorf("the directory from the environment was written to: %v", err)
	}
}

func TestCommandReportsAFailedUpdate(t *testing.T) {
	server := newListingServer(t)
	server.Close()
	h, _ := newHarness(t)
	h.registries = server.registries()
	if status := h.run("update"); status != ExitFailed || !strings.Contains(h.stderr.String(), "Any copy already in place is unchanged.") {
		t.Errorf("status %d, stderr %q", status, h.stderr.String())
	}
}

func TestCommandReportsADamagedCopy(t *testing.T) {
	h, dir := newHarness(t)
	if err := os.WriteFile(filepath.Join(dir, CopyFile), []byte("not a copy\n"), filePerm); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"status"}, {"lookup", "3c:22:fb:01:02:03"}} {
		if status := h.run(args...); status != ExitFailed || !strings.Contains(h.stderr.String(), "damaged") {
			t.Errorf("%v: status %d, stderr %q", args, status, h.stderr.String())
		}
	}
}

func TestNotesForTheVendorColumn(t *testing.T) {
	if got := noteFor(nil); got != "" {
		t.Errorf("a copy in place gives the note %q", got)
	}
	if got := noteFor(ErrNoCopy); got != MissingNote || !strings.Contains(got, "raadmap vendor update") {
		t.Errorf("no copy gives the note %q", got)
	}
	if got := noteFor(errDamaged); got != DamagedNote {
		t.Errorf("a damaged copy gives the note %q", got)
	}
}

func TestDefaultDirHonoursTheEnvironment(t *testing.T) {
	t.Setenv(DirEnv, "/somewhere/chosen")
	if dir, err := DefaultDir(); err != nil || dir != "/somewhere/chosen" {
		t.Errorf("DefaultDir() = %q, %v", dir, err)
	}
	t.Setenv(DirEnv, "")
	dir, err := DefaultDir()
	if err != nil {
		t.Skipf("this machine has no cache directory: %v", err)
	}
	if !strings.HasSuffix(dir, filepath.Join("raadmap", "vendor")) {
		t.Errorf("DefaultDir() = %q; want a raadmap/vendor folder in the cache directory", dir)
	}
}
