package output

import (
	"fmt"
	"strings"

	"github.com/cortextrace/raadmap/internal/colour"
)

// This file writes what the text report says about devices on the local
// network: the lines under an address that carries a Neighbour, and the
// table that lists every such device side by side.

// Words of the lines and of the table.
const (
	// localAddressNote explains a hardware address no maker can be read
	// from.
	localAddressNote = "set locally or randomised, so it names no maker"
	// localAddressCell stands in the table's VENDOR column for such an
	// address.
	localAddressCell = "(set locally)"
	// heldNote is added to the status of an address that did not answer
	// while the operating system still held its hardware address.
	heldNote = "Its hardware address was in this system's neighbour table from before the scan, " +
		"so the device was on the network recently."
	// devicesTitle heads the table of devices.
	devicesTitle = "Devices on the local network"
	// textDeviceNamesLimit and textDeviceVendorLimit are the most
	// characters the table's NAMES and VENDOR columns print, so a row stays
	// near the width of a terminal; the lines under each address give every
	// name and the whole of the maker's.
	textDeviceNamesLimit  = 40
	textDeviceVendorLimit = 28
)

// neighbour writes what local network discovery learned of an address: its
// hardware address and maker, how it was found, the names it goes by and
// what the device says of itself. Every value is the device's own or comes
// from a registry keyed by it, so each line is written with hanging and no
// part of a value can start a line of its own.
func (t *textReport) neighbour(h hostReport) {
	n := h.Neighbour
	if n == nil {
		return
	}
	t.optionalHanging("Hardware address: ", hardwareText(*n))
	t.optionalHanging("Found by: ", foundByText(*n, t.opts.listLimit()))
	t.optionalHanging("Device names: ", deviceNamesText(n.Names, t.opts.listLimit()))
	t.optionalHanging("Device: ", joinNonEmpty(", ", labelled("maker", n.Maker), labelled("model", n.Model)))
	if services, omitted := boundedList(n.Services, t.opts.listLimit(), textFieldLimit); len(services) > 0 {
		t.optionalHanging("Services announced: ", listText(services, omitted))
	}
	t.optionalHanging("Workgroup: ", bounded(n.Workgroup, textFieldLimit))
}

// optionalHanging writes a line of the report's own label followed by a
// value, only when there is a value.
func (t *textReport) optionalHanging(lead, value string) {
	if value != "" {
		t.labelled(0, lead, value)
	}
}

// hardwareText is a device's hardware address followed, in brackets, by the
// organisation its block is assigned to, or by a note when the address was
// set locally and so names none.
func hardwareText(n Neighbour) string {
	if n.HardwareAddress == "" {
		return ""
	}
	text := bounded(n.HardwareAddress, textShortLimit)
	switch {
	case n.Vendor != "":
		text += " (" + bounded(n.Vendor, textFieldLimit) + ")"
	case n.AddressKind == AddressLocal:
		text += " (" + localAddressNote + ")"
	}
	return text
}

// foundByText lists the ways a device was found and, in brackets, the
// interface it was seen on.
func foundByText(n Neighbour, limit int) string {
	methods, omitted := boundedList(n.Methods, limit, textShortLimit)
	text := listText(methods, omitted)
	if n.Interface != "" {
		text = joinNonEmpty(" ", text, "(interface "+bounded(n.Interface, textShortLimit)+")")
	}
	return text
}

// deviceNamesText lists the names a device gave, each followed by where the
// name came from.
func deviceNamesText(names []DeviceName, limit int) string {
	omitted := 0
	if limit > 0 && len(names) > limit {
		omitted = len(names) - limit
		names = names[:limit]
	}
	items := make([]string, len(names))
	for i, name := range names {
		items[i] = bounded(name.Name, textFieldLimit)
		if name.Source != "" {
			items[i] += " (" + bounded(name.Source, textShortLimit) + ")"
		}
	}
	return listText(items, omitted)
}

// devicesHeader names the columns of the table of devices.
var devicesHeader = []string{"ADDRESS", "HARDWARE ADDRESS", "VENDOR", "INTERFACE", "LATENCY", "FOUND BY", "NAMES"}

// devices writes the table of every address that carries a Neighbour, one
// to a row, in the manner of a tool that lists the neighbours of a network.
// A row always begins with the address and is never broken, so nothing a
// device supplied can start a line.
func (t *textReport) devices(hosts []hostReport) {
	var rows [][]string
	answered, held := 0, 0
	for _, h := range hosts {
		if h.Neighbour == nil {
			continue
		}
		rows = append(rows, deviceRow(h.Host))
		if h.Up {
			answered++
		} else if heldFromEarlier(h.Neighbour) {
			held++
		}
	}
	if len(rows) == 0 {
		return
	}
	widths := columnWidths(devicesHeader, rows)
	t.blank()
	t.styledLine(0, colour.Label, devicesTitle)
	t.styledLine(0, colour.Label, alignRow(devicesHeader, widths))
	for _, row := range rows {
		t.leading(0, alignRow(row, widths), styled(colour.Host, row[0]))
	}
	t.paragraph(0, devicesSummary(len(rows), answered, held))
}

// deviceRow builds the cells of one device's row, in the order of
// devicesHeader.
func deviceRow(h Host) []string {
	n := h.Neighbour
	latency := ""
	if h.LatencyMS > 0 {
		latency = latencyText(h.LatencyMS)
	}
	methods, _ := boundedList(n.Methods, textListLimit, textShortLimit)
	return []string{
		bounded(h.IP, textShortLimit*2),
		bounded(n.HardwareAddress, textShortLimit),
		vendorCell(*n),
		bounded(n.Interface, textShortLimit),
		latency,
		strings.Join(methods, ", "),
		bounded(strings.Join(deviceNames(h), ", "), textDeviceNamesLimit),
	}
}

// vendorCell is the VENDOR column of a device: the organisation its
// hardware address block is assigned to, or a mark when the address was set
// locally.
func vendorCell(n Neighbour) string {
	if n.Vendor == "" && n.AddressKind == AddressLocal {
		return localAddressCell
	}
	return bounded(n.Vendor, textDeviceVendorLimit)
}

// devicesSummary closes the table: how many devices it lists, how many of
// them answered during the scan and how many are known only from the
// operating system's neighbour table.
func devicesSummary(listed, answered, held int) string {
	text := fmt.Sprintf("%d %s listed; %d answered during the scan", listed, plural(listed, "device", "devices"), answered)
	if held > 0 {
		text += fmt.Sprintf(", %d did not and %s known only from this system's neighbour table", held, plural(held, "is", "are"))
	}
	return text + "."
}
