package maker

import (
	"sync"
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

// The signature local network discovery calls, for the package's function
// and for a table's method. The discovery code is written against it in
// another package; a change here must be made there too.
var (
	_ func(hardwareAddress string) (vendor string, kind string) = Lookup
	_ func(hardwareAddress string) (vendor string, kind string) = new(Table).Lookup
)

// useDefaultDir points the package's default copy at dir for one test and
// makes the package read it afresh, before and after.
func useDefaultDir(t *testing.T, dir string) {
	t.Helper()
	t.Setenv(DirEnv, dir)
	loadDefault = sync.OnceValues(readDefault)
	t.Cleanup(func() { loadDefault = sync.OnceValues(readDefault) })
}

func TestPackageLookupReadsTheDefaultCopy(t *testing.T) {
	dir := t.TempDir()
	if err := fixtureTable(t).save(dir); err != nil {
		t.Fatal(err)
	}
	useDefaultDir(t, dir)
	if vendor, kind := Lookup("3C-22-FB-01-02-03"); vendor != "Example Maker Ltd" || kind != output.AddressUniversal {
		t.Errorf("Lookup = %q, %q", vendor, kind)
	}
	if vendor, kind := Lookup("da:a1:19:12:34:56"); vendor != "" || kind != output.AddressLocal {
		t.Errorf("Lookup of a local address = %q, %q", vendor, kind)
	}
	if note := Note(); note != "" {
		t.Errorf("with a copy in place Note() = %q", note)
	}
	n := output.Neighbour{HardwareAddress: "70B3D5A01001"}
	Fill(&n)
	if n.HardwareAddress != "70:b3:d5:a0:10:01" || n.Vendor != "Small Block Studio" || n.AddressKind != output.AddressUniversal {
		t.Errorf("Fill gave %+v", n)
	}
}

func TestPackageLookupWithNoCopySaysHowToFetchIt(t *testing.T) {
	useDefaultDir(t, t.TempDir())
	if vendor, kind := Lookup("3c:22:fb:01:02:03"); vendor != "" || kind != output.AddressUniversal {
		t.Errorf("Lookup with no copy = %q, %q; want no vendor and the kind", vendor, kind)
	}
	if vendor, kind := Lookup("da:a1:19:12:34:56"); vendor != "" || kind != output.AddressLocal {
		t.Errorf("Lookup of a local address with no copy = %q, %q", vendor, kind)
	}
	if note := Note(); note != MissingNote {
		t.Errorf("Note() = %q; want %q", note, MissingNote)
	}
	n := output.Neighbour{HardwareAddress: "3c:22:fb:01:02:03"}
	Fill(&n)
	if n.Vendor != "" || n.AddressKind != output.AddressUniversal {
		t.Errorf("Fill with no copy gave %+v", n)
	}
}
