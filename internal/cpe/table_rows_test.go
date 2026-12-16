package cpe

import (
	"slices"
	"strings"
	"testing"
)

// TestOSWithAReleaseNumber checks that a distribution named with its release
// finds the distribution's row, and that nothing else loses its end.
func TestOSWithAReleaseNumber(t *testing.T) {
	table := defaultTable(t)
	debian := []string{"cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*"}
	for _, name := range []string{"Debian 12", "Debian 13", "debian 12.5", " Debian 12 "} {
		if got := table.OSNames(name); !slices.Equal(got, debian) {
			t.Errorf("OSNames(%q) = %v, want Debian's identifier", name, got)
		}
	}
	// Win64 has a row of its own and is not read as "Win" release 64.
	if got := table.OSNames("Win64"); len(got) != 1 || !strings.Contains(got[0], ":microsoft:windows:") {
		t.Errorf("OSNames(Win64) = %v", got)
	}
	for _, name := range []string{"12", "Debian12", "Plan 9", ""} {
		if _, ok := table.OS(name); ok {
			t.Errorf("OS(%q) found a row; it names no system in the table", name)
		}
	}
}

// TestNewProductsOfTheDetailStage checks the rows for the applications the
// detail stage identifies: their identifiers, and a reason where the
// dictionary has none.
func TestNewProductsOfTheDetailStage(t *testing.T) {
	table := defaultTable(t)
	names := map[string]string{
		"Jenkins":       "cpe:2.3:a:jenkins:jenkins:2.479.3:*:*:*:*:*:*:*",
		"Prometheus":    "cpe:2.3:a:prometheus:prometheus:2.479.3:*:*:*:*:*:*:*",
		"Portainer":     "cpe:2.3:a:portainer:portainer:2.479.3:*:*:*:*:*:*:*",
		"MinIO":         "cpe:2.3:a:minio:minio:2.479.3:*:*:*:*:*:*:*",
		"MinIO Console": "cpe:2.3:a:minio:console:2.479.3:*:*:*:*:*:*:*",
	}
	for product, want := range names {
		if got := table.Names(product, "2.479.3"); len(got) == 0 || got[0] != want {
			t.Errorf("Names(%q) = %v, want first %s", product, got, want)
		}
	}
	for _, product := range []string{"OWASP Juice Shop", "Container image registry", "Go net/http server"} {
		entry, ok := table.Product(product)
		if !ok || len(entry.IDs) != 0 || entry.None == "" {
			t.Errorf("Product(%q) = %+v (found %v), want a row with a reason and no identifier", product, entry, ok)
		}
	}
	if jenkins, _ := table.Product("Jenkins"); len(jenkins.MatchIDs) != 2 || jenkins.MatchIDs[1].Vendor != "cloudbees" {
		t.Errorf("Jenkins must also be searched under its older vendor name: %+v", jenkins.MatchIDs)
	}
}

// TestSystemNamesAndFamilies checks what the vulnerability matcher reads of
// an operating system by its identifier: the name a scan reports it under,
// and its family, by which one stated system rules another out.
func TestSystemNamesAndFamilies(t *testing.T) {
	table := defaultTable(t)
	names := map[string]string{
		"o:alpinelinux:alpine_linux": "Alpine",
		"o:debian:debian_linux":      "Debian",
		"o:linux:linux_kernel":       "Linux",
		"o:microsoft:windows":        "Windows",
		// Two rows carry it; the first is the name given.
		"o:redhat:enterprise_linux": "Red Hat Enterprise Linux",
	}
	for id, want := range names {
		if got, ok := table.SystemName(id); !ok || got != want {
			t.Errorf("SystemName(%s) = %q, %v; want %q", id, got, ok, want)
		}
	}
	// Every Linux distribution, and the kernel they share, is one family.
	for _, id := range []string{"o:linux:linux_kernel", "o:debian:debian_linux", "o:canonical:ubuntu_linux",
		"o:alpinelinux:alpine_linux", "o:redhat:enterprise_linux", "o:amazon:amazon_linux", "o:archlinux:arch_linux"} {
		if family, ok := table.SystemFamily(id); !ok || family != "linux" {
			t.Errorf("SystemFamily(%s) = %q, %v; want linux", id, family, ok)
		}
	}
	// A row with no family is a family of its own, so two such systems,
	// and either of them and Linux, are of different families.
	families := map[string]bool{}
	for _, id := range []string{"o:microsoft:windows", "o:freebsd:freebsd", "o:openbsd:openbsd", "o:oracle:solaris", "o:linux:linux_kernel"} {
		family, ok := table.SystemFamily(id)
		if !ok || family == "" || families[family] {
			t.Errorf("SystemFamily(%s) = %q, %v; want a family no other of these has", id, family, ok)
		}
		families[family] = true
	}
	for _, id := range []string{"o:example:unlisted", "a:openbsd:openssh", ""} {
		if name, ok := table.SystemName(id); ok {
			t.Errorf("SystemName(%q) = %q; the table has no such system", id, name)
		}
		if family, ok := table.SystemFamily(id); ok {
			t.Errorf("SystemFamily(%q) = %q; the table has no such system", id, family)
		}
	}
}

// TestParseTableRefusesAMisplacedFamily checks the mistakes a row could make
// with its family.
func TestParseTableRefusesAMisplacedFamily(t *testing.T) {
	const head = "dictionary:\n  url: https://example.org\n  checked: \"2099-01-02\"\nproducts:\n  - product: Thing\n    cpe: [a:x:y]\n"
	cases := map[string]string{
		"family on a product":      head + "    family: linux\n",
		"family without cpe":       head + "operating_systems:\n  - os: Unix\n    none: a family of systems\n    family: unix\n",
		"family not a word":        head + "operating_systems:\n  - os: Linux\n    cpe: [o:x:y]\n    family: The Linux Family\n",
		"one system, two families": head + "operating_systems:\n  - os: Red\n    cpe: [o:x:y]\n    family: linux\n  - os: Hat\n    cpe: [o:x:y]\n",
	}
	for name, text := range cases {
		if _, err := ParseTable([]byte(text)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	good := head + "operating_systems:\n  - os: Red\n    cpe: [o:x:y]\n    family: linux\n  - os: Hat\n    cpe: [o:x:y]\n    family: linux\n"
	if _, err := ParseTable([]byte(good)); err != nil {
		t.Errorf("two names of one system that share a family: %v", err)
	}
}
