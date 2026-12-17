package names

import (
	"runtime"
	"strings"
	"testing"
)

// TestADescriptionIsReadWithinBounds holds the reading of a device's
// description to small bounds: one past 64 KiB is not read, nesting past
// maxDescriptionDepth refuses it, the reading stops at the end of the root
// device, and a hostile description the size of the bound costs a small
// amount of memory to read, whatever its shape.
func TestADescriptionIsReadWithinBounds(t *testing.T) {
	if maxDescriptionBytes > 64<<10 {
		t.Errorf("a description of %d bytes is read; the bound is 64 KiB", maxDescriptionBytes)
	}
	if found := readDescription([]byte("<root><x>" + strings.Repeat("<a>", maxDescriptionDepth) + strings.Repeat("</a>", maxDescriptionDepth) +
		"</x><device><friendlyName>Deep</friendlyName></device></root>")); len(found.names) != 0 {
		t.Errorf("a description nested past %d levels was read: %+v", maxDescriptionDepth, found)
	}
	trailing := "<root><device><friendlyName>Router</friendlyName></device>" + strings.Repeat("<a>", 4*maxDescriptionDepth)
	if found := readDescription([]byte(trailing)); len(found.names) != 1 || found.names[0] != "Router" {
		t.Errorf("what follows the root device was parsed: %+v", found)
	}

	n := maxDescriptionBytes
	hostile := map[string]string{
		"nesting":    strings.Repeat("<a>", n/3),
		"devices":    "<root>" + strings.Repeat("<device>", n/8-1),
		"attributes": "<root " + strings.Repeat(`a="" `, n/6) + ">",
		"namespaces": strings.Repeat(`<a xmlns:p="x">`, n/16),
	}
	for name, body := range hostile {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		readDescription([]byte(body))
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > 4<<20 {
			t.Errorf("%s: reading %d bytes allocated %d KiB", name, len(body), used>>10)
		}
	}
}
