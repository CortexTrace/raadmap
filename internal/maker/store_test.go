package maker

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestACopyReadsBackAsItWasWritten(t *testing.T) {
	table := fixtureTable(t)
	dir := t.TempDir()
	if err := table.save(dir); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Fetched().Equal(fixtureTime) {
		t.Errorf("downloaded at %v; want %v", loaded.Fetched(), fixtureTime)
	}
	if loaded.Blocks() != table.Blocks() || len(loaded.Sources()) != len(table.Sources()) {
		t.Errorf("read back %d blocks from %d sources; want %d from %d",
			loaded.Blocks(), len(loaded.Sources()), table.Blocks(), len(table.Sources()))
	}
	for i, source := range loaded.Sources() {
		if source != table.Sources()[i] {
			t.Errorf("source %d = %+v; want %+v", i, source, table.Sources()[i])
		}
	}
	for _, address := range []string{"3c:22:fb:01:02:03", "70:b3:d5:a0:10:01", "70:b3:d5:a0:20:01", "00:50:c2:00:10:01", "08:00:30:00:00:01"} {
		wantVendor, wantKind := table.Lookup(address)
		gotVendor, gotKind := loaded.Lookup(address)
		if gotVendor != wantVendor || gotKind != wantKind || gotVendor == "" {
			t.Errorf("%s read back as %q, %q; want %q, %q", address, gotVendor, gotKind, wantVendor, wantKind)
		}
	}
	// A copy read back knows which large blocks are divided, as the table
	// it was written from does.
	if vendor, _ := loaded.Lookup("70:b3:d5:b0:00:01"); vendor != "" {
		t.Errorf("an address in no listed piece of a divided block read back as %q", vendor)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != CopyFile {
		t.Errorf("the directory should hold only %s after an update: %v %v", CopyFile, entries, err)
	}
}

func TestTwoCopiesOfTheSameListingsAreTheSameBytes(t *testing.T) {
	var first, second bytes.Buffer
	if err := fixtureTable(t).writeCopy(&first); err != nil {
		t.Fatal(err)
	}
	if err := fixtureTable(t).writeCopy(&second); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Error("the same listings were written as different bytes")
	}
	if !strings.HasPrefix(first.String(), formatLine+"\n# fetched\t2026-12-15T09:30:00Z\n# source\tMA-L\t") {
		t.Errorf("unexpected opening lines:\n%s", first.String())
	}
	if !strings.Contains(first.String(), "\n3c22fb\tExample Maker Ltd\n") || !strings.Contains(first.String(), "\n70b3d5a01\tSmall Block Studio\n") {
		t.Errorf("block lines are missing:\n%s", first.String())
	}
}

func TestLoadSaysWhenThereIsNoCopy(t *testing.T) {
	if _, err := Load(t.TempDir()); !errors.Is(err, ErrNoCopy) {
		t.Errorf("error %v; want ErrNoCopy", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "never", "made")); !errors.Is(err, ErrNoCopy) {
		t.Errorf("error %v; want ErrNoCopy for a directory that does not exist", err)
	}
}

func TestLoadRefusesADamagedCopy(t *testing.T) {
	const fetched = "# fetched\t2026-12-15T09:30:00Z\n"
	damaged := map[string]string{
		"empty":                 "",
		"another file":          "hello\n",
		"no download date":      formatLine + "\n3c22fb\tExample Maker Ltd\n",
		"unreadable date":       formatLine + "\n# fetched\tyesterday\n",
		"date missing":          formatLine + "\n# fetched\n",
		"no tab":                formatLine + "\n" + fetched + "3c22fb Example Maker Ltd\n",
		"prefix of five digits": formatLine + "\n" + fetched + "3c22f\tExample Maker Ltd\n",
		"prefix not a number":   formatLine + "\n" + fetched + "3c22fz\tExample Maker Ltd\n",
		"no name":               formatLine + "\n" + fetched + "3c22fb\t\n",
		"bad source line":       formatLine + "\n" + fetched + "# source\tMA-L\tmany\n",
		"a line too long":       formatLine + "\n" + fetched + "3c22fb\t" + strings.Repeat("x", 2*maxLineBytes) + "\n",
	}
	for name, text := range damaged {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, CopyFile), []byte(text), filePerm); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); !errors.Is(err, errDamaged) {
			t.Errorf("%s: error %v; want errDamaged", name, err)
		}
	}
}

func TestLoadCleansACopySomeoneEdited(t *testing.T) {
	text := formatLine + "\n# fetched\t2026-12-15T09:30:00Z\n# a header from a later version\n" +
		"3c22fb\tEvil\x1b[31m Maker\x07\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, CopyFile), []byte(text), filePerm); err != nil {
		t.Fatal(err)
	}
	table, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if vendor, _ := table.Lookup("3c:22:fb:00:00:01"); vendor != "Evil[31m Maker" {
		t.Errorf("an edited name was read as %q", vendor)
	}
}
