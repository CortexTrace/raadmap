package maker

import (
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/output"
)

// Block sizes the IEEE assigns, as the number of leading bits of an address
// that name the block's holder. The IEEE's own description: a large block
// (MA-L) holds 2^24 addresses, a medium block (MA-M) 2^20 and a small
// block (MA-S, and the older IAB) 2^12.
const (
	largePrefixBits  = 24
	mediumPrefixBits = 28
	smallPrefixBits  = 36
)

// prefixLengths lists the block sizes from the smallest block to the
// largest. A lookup tries them in this order, because the IEEE divides
// some large blocks into medium and small ones: the most specific
// assignment is the one that names the maker.
var prefixLengths = []int{smallPrefixBits, mediumPrefixBits, largePrefixBits}

// nameSeparator joins the names of a block the listings give to more than
// one organisation, which a handful of early assignments are.
const nameSeparator = " / "

// Source is one of the IEEE's listings as a local copy holds it.
type Source struct {
	// Registry is the IEEE's name for the listing, for example "MA-L".
	Registry string
	// URL is the address the listing was downloaded from.
	URL string
	// Blocks is how many assignments were kept from it.
	Blocks int
}

// Table is a local copy of the IEEE's assignments, ready for lookups. A
// nil *Table is a copy that holds nothing: its Lookup still tells a
// universal address from a local one.
type Table struct {
	// fetched is when the listings were downloaded.
	fetched time.Time
	// sources are the listings the copy was built from.
	sources []Source
	// blocks holds the organisation for each assigned block: by the length
	// of the block's prefix in bits, then by the prefix as a number.
	blocks map[int]map[uint64]string
	// divided holds the prefix of each large block that has a smaller
	// block inside it. The IEEE keeps such a large block in its own name
	// and assigns the pieces, so the large block's entry names no maker.
	divided map[uint64]bool
}

// newTable returns an empty table.
func newTable() *Table {
	blocks := make(map[int]map[uint64]string, len(prefixLengths))
	for _, bits := range prefixLengths {
		blocks[bits] = make(map[uint64]string)
	}
	return &Table{blocks: blocks, divided: make(map[uint64]bool)}
}

// put stores the organisation a block belongs to. A block smaller than a
// large one marks the large block it lies in as divided.
func (t *Table) put(bits int, prefix uint64, organisation string) {
	t.blocks[bits][prefix] = organisation
	if bits > largePrefixBits {
		t.divided[prefix>>(bits-largePrefixBits)] = true
	}
}

// add records that the block with this prefix belongs to organisation.
// The listings give a few blocks to more than one organisation; every name
// is kept, joined, up to the bound on a name's length.
func (t *Table) add(bits int, prefix uint64, organisation string) {
	held, taken := t.blocks[bits][prefix]
	switch {
	case !taken:
		t.put(bits, prefix, organisation)
	case !holds(held, organisation):
		t.put(bits, prefix, cleanName(held+nameSeparator+organisation))
	}
}

// holds reports whether organisation is already one of the joined names.
func holds(joined, organisation string) bool {
	for name := range strings.SplitSeq(joined, nameSeparator) {
		if name == organisation {
			return true
		}
	}
	return false
}

// Lookup names the organisation a hardware address's block is assigned to
// and says what kind of address it is. Its signature is the one local
// network discovery calls:
//
//	Lookup(hardwareAddress string) (vendor string, kind string)
//
// kind is output.AddressUniversal or output.AddressLocal. vendor is empty
// for a local address, for a block the copy does not list, and when the
// table is nil. Both are empty for text that is not a hardware address and
// for a multicast or broadcast address.
func (t *Table) Lookup(hardwareAddress string) (vendor string, kind string) {
	a, ok := parseAddress(hardwareAddress)
	if !ok {
		return "", ""
	}
	kind = a.kind()
	if kind != output.AddressUniversal || t == nil {
		return "", kind
	}
	return t.organisation(a), kind
}

// organisation returns the holder of the most specific block that
// contains the address, or nothing when no listed block does. An address
// in a divided large block, but in none of its listed pieces, has no
// holder: the large block's own entry is the registry's, not a maker's.
func (t *Table) organisation(a address) string {
	value := a.value()
	for _, bits := range prefixLengths {
		prefix := value >> (addressBits - bits)
		if bits == largePrefixBits && t.divided[prefix] {
			return ""
		}
		if name, ok := t.blocks[bits][prefix]; ok {
			return name
		}
	}
	return ""
}

// Fetched returns when the copy's listings were downloaded.
func (t *Table) Fetched() time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.fetched
}

// Sources returns the listings the copy was built from.
func (t *Table) Sources() []Source {
	if t == nil {
		return nil
	}
	return append([]Source(nil), t.sources...)
}

// Blocks returns how many assigned blocks the copy holds.
func (t *Table) Blocks() int {
	if t == nil {
		return 0
	}
	total := 0
	for _, blocks := range t.blocks {
		total += len(blocks)
	}
	return total
}

// Stale reports whether the copy is older than StaleAfter at now.
func (t *Table) Stale(now time.Time) bool {
	return t != nil && now.Sub(t.fetched) > StaleAfter
}
