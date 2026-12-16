package doclab

import (
	"context"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/cortextrace/raadmap/internal/maker"
)

// This file is the laboratory's registry of hardware address blocks: three
// listings in the layout of the IEEE Registration Authority's public
// listings, and the building of a local copy from them. Every organisation
// in them is invented, and no row is copied from the real registry.

// The invented listings. The first block is the one the hardware addresses
// reserved for documentation lie in (RFC 7042), so the devices of the
// scripted network have a maker to name. The block of the second listing
// lies inside a block of the first, and that of the third inside the
// second's, as the IEEE's own smaller blocks do.
const (
	listingHeader = "Registry,Assignment,Organization Name,Organization Address\r\n"
	largeListing  = listingHeader +
		"MA-L,00005E,Example Networks,1 Sample Street Testville AU 2000\r\n" +
		"MA-L,3C22FB,Example Maker Ltd,2 Sample Street Testville AU 2000\r\n" +
		"MA-L,70B3D5,Registry Holding Body,3 Standards Way Normtown US 08854\r\n"
	mediumListing = listingHeader +
		"MA-M,70B3D5A,Medium Block Works,6 Middle Road Halfway NZ\r\n"
	smallListing = listingHeader +
		"MA-S,70B3D5A01,Small Block Studio,7 Little Close Tinytown IE\r\n"
)

// The paths the stand-in serves the listings at.
const (
	largePath  = "/oui.csv"
	mediumPath = "/mam.csv"
	smallPath  = "/oui36.csv"
)

// How many leading bits of an address name the holder of a block of each
// registry (the IEEE's MA-L, MA-M and MA-S).
const (
	largeBits  = 24
	mediumBits = 28
	smallBits  = 36
)

// Registries starts a stand-in for the IEEE's server on this machine and
// returns the listings it serves. Call the returned function to stop it.
func Registries() (registries []maker.Registry, stop func()) {
	mux := http.NewServeMux()
	for path, listing := range map[string]string{largePath: largeListing, mediumPath: mediumListing, smallPath: smallListing} {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(listing))
		})
	}
	server := httptest.NewServer(mux)
	return []maker.Registry{
		{Name: "MA-L", URL: server.URL + largePath, PrefixBits: largeBits},
		{Name: "MA-M", URL: server.URL + mediumPath, PrefixBits: mediumBits},
		{Name: "MA-S", URL: server.URL + smallPath, PrefixBits: smallBits},
	}, server.Close
}

// BuildRegistry builds the laboratory's copy of the registry in dir, as
// "raadmap vendor update" builds a real one, from the stand-in of
// Registries. The copy is stamped with Built, so it is the same on every
// run.
func BuildRegistry(ctx context.Context, dir string) error {
	registries, stop := Registries()
	defer stop()
	_, err := maker.Update(ctx, maker.Options{
		Dir:        dir,
		Registries: registries,
		Now:        func() time.Time { return Built },
	})
	return err
}
