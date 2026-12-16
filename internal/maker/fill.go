package maker

import "github.com/cortextrace/raadmap/internal/output"

// Fill completes a device's record from its hardware address, using the
// local copy in the default directory: it rewrites HardwareAddress in
// lower case with colons and sets AddressKind and Vendor. A record with
// no hardware address, or one that cannot be read as such, is left as it
// is.
func Fill(n *output.Neighbour) {
	table, _ := Default()
	table.Fill(n)
}

// Fill completes a device's record as the package's Fill does, from this
// table. A nil table still sets the address's form and kind.
func (t *Table) Fill(n *output.Neighbour) {
	if n == nil {
		return
	}
	normal, ok := Normalise(n.HardwareAddress)
	if !ok {
		return
	}
	n.HardwareAddress = normal
	n.Vendor, n.AddressKind = t.Lookup(normal)
}
