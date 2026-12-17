// Command convert turns the permissively licensed fingerprint collections
// that THIRD_PARTY.md lists into RaadMap's own formats: the family files of
// the fingerprint database (db/converted-*.yaml), their product identifier
// rows (db/cpe-converted.yaml) and the example texts each converted entry
// must match (db/testdata/converted-examples.yaml).
//
// Each collection is pinned to one commit below. The converter refuses a
// checkout at any other commit, so that running it again gives the same
// files, and a newer commit is taken only by changing the pin here and the
// version in THIRD_PARTY.md together.
//
// Run it from the repository root, with a checkout of every collection,
// because the converted files are removed and written afresh each time:
//
//	go run ./tools/convert -xml <checkout>/xml -ssh <checkout> -templates <checkout> \
//		-honeypot-json <checkout> -honeypot-py <checkout> -out db
//
// It prints what it read, what it wrote and every entry it left out with
// the reason. A converted entry is written only when its pattern runs in
// Go's regular expression syntax and every example text its source gives
// is matched by RaadMap's own matcher, through the same part of the same
// probe's answer a scan reads, with the version the source expects.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// pin is one collection at the commit RaadMap's converted data was made
// from.
type pin struct {
	// entry is the collection's row in THIRD_PARTY.md, which every
	// converted entry cites as its source.
	entry string
	// commit is the pinned commit of the collection's repository.
	commit string
}

// The collections the converter reads, each at its pinned commit.
var (
	xmlPin       = pin{entry: "Recog", commit: "f1191e24332c51d6a3d98457f64fba8dec340784"}
	sshPin       = pin{entry: "ssh-audit", commit: "c5ed3036ae938ca06052257c867feffcdd881397"}
	templatesPin = pin{entry: "nuclei-templates", commit: "28e9335acea7c5fdaf5c795d69fdf3833c1d520c"}
)

func main() {
	xmlDir := flag.String("xml", "", "the xml folder of the XML fingerprint collection")
	sshDir := flag.String("ssh", "", "a checkout of the SSH audit tool")
	templatesDir := flag.String("templates", "", "a checkout of the detection template collection")
	honeypotJSON := flag.String("honeypot-json", "", "a checkout of the honeypot signature collection kept as JSON")
	honeypotPy := flag.String("honeypot-py", "", "a checkout of the honeypot signature collection kept as Python")
	outDir := flag.String("out", "db", "the database folder to write into")
	flag.Parse()
	src := sources{xml: *xmlDir, ssh: *sshDir, templates: *templatesDir, honeypotJSON: *honeypotJSON, honeypotPy: *honeypotPy}
	if src.xml == "" || src.ssh == "" || src.templates == "" || src.honeypotJSON == "" || src.honeypotPy == "" {
		fmt.Fprintln(os.Stderr, "convert: name every collection (-xml, -ssh, -templates, -honeypot-json, -honeypot-py); the converted files are written afresh from all of them together")
		os.Exit(2)
	}
	if err := run(src, *outDir); err != nil {
		fmt.Fprintln(os.Stderr, "convert:", err)
		os.Exit(1)
	}
}

// sources are the checkouts the converter was given; an empty one is not
// converted.
type sources struct {
	xml, ssh, templates, honeypotJSON, honeypotPy string
}

// run converts every collection named and writes the results.
func run(src sources, outDir string) error {
	rep := &Report{}
	set := newEntrySet(outDir)
	xmlDir, sshDir, templatesDir := src.xml, src.ssh, src.templates
	if xmlDir != "" {
		if err := checkPin(filepath.Dir(filepath.Clean(xmlDir)), xmlPin); err != nil {
			return err
		}
		if err := set.addXML(xmlDir, rep); err != nil {
			return err
		}
	}
	if sshDir != "" {
		if err := checkPin(sshDir, sshPin); err != nil {
			return err
		}
		if err := set.addSSH(sshDir, rep); err != nil {
			return err
		}
	}
	if templatesDir != "" {
		if err := checkPin(templatesDir, templatesPin); err != nil {
			return err
		}
		if err := set.addTemplates(templatesDir, rep); err != nil {
			return err
		}
	}
	if err := set.addHoneypots(src.honeypotJSON, src.honeypotPy, rep); err != nil {
		return err
	}
	if err := set.verify(rep); err != nil {
		return err
	}
	if err := set.write(); err != nil {
		return err
	}
	rep.print(os.Stdout)
	return nil
}

// checkPin refuses a checkout that is not at the pinned commit.
func checkPin(dir string, p pin) error {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return fmt.Errorf("%s: reading the commit of %s: %w", p.entry, dir, err)
	}
	if got := strings.TrimSpace(string(out)); got != p.commit {
		return fmt.Errorf("%s: %s is at commit %s; the converter is pinned to %s", p.entry, dir, got, p.commit)
	}
	return nil
}
