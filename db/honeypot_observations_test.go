package db

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/honeypot"
	"github.com/cortextrace/raadmap/internal/output"
)

// expectedSignatures lists, for each stored observation of a honeypot
// program, the honeypot signatures of db/honeypots.yaml its answers must
// match. An observed signature is proven against the answers it was
// written from, as an identifying entry is by the replay of its
// observation (observations_test.go).
var expectedSignatures = map[string][]string{
	"cowrie-2222.yaml":       {"cowrie-ssh-greeting", "cowrie-hassh-server", "cowrie-ssh-refusal-lf"},
	"dionaea-ftp.yaml":       {"dionaea-ftp-diskstation"},
	"dionaea-smb.yaml":       {"dionaea-smb1-homeuser"},
	"dionaea-mysql.yaml":     {"dionaea-mysql-fixed-scramble"},
	"dionaea-memcached.yaml": {"dionaea-memcached-memory-limit"},
	"conpot-ftp.yaml":        {"conpot-ftp-greeting-200"},
	"conpot-http.yaml":       {"conpot-http-last-modified-1993", "conpot-http-title-s7-200"},
	"conpot-s7.yaml":         {"conpot-s7-default-serial"},
	"conpot-enip.yaml":       {"conpot-enip-default-serial"},
}

// scannedOnly lists the observed signatures the collector could not record,
// each with the reason. No stored answers prove such a signature, so this
// test cannot: it rests on the scan of the running program recorded in
// docs/HONEYPOTS.md ("What RaadMap was checked against"), and it is held to
// the weight of a sign that never decides a verdict alone.
var scannedOnly = map[string]string{
	"dionaea-mssql-8.0.528": "Dionaea's SQL Server service stops answering for minutes once it is sent another protocol's opening while it starts, which the collector's polling does",
}

// TestHoneypotObservations matches every answer of each honeypot
// observation against the database's signatures and requires each
// expected signature among the matches. It also requires every observed
// signature of db/honeypots.yaml to be proven by one observation, unless
// scannedOnly gives the reason it could not be recorded.
func TestHoneypotObservations(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	proven := make(map[string]string)
	for name, want := range expectedSignatures {
		obs, err := readObservation(filepath.Join("observations", name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, a := range obs.Answers {
			data, err := output.Unquote(a.Data)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for _, s := range d.Signatures(a.Probe, data) {
				got = append(got, s.ID)
			}
		}
		for _, id := range want {
			if !slices.Contains(got, id) {
				t.Errorf("%s: signature %s did not match; matched %q", name, id, got)
			}
			proven[id] = obs.Image
		}
	}
	raw, err := Files.ReadFile("honeypots.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var f fingerprint.File
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, e := range f.Fingerprints {
		if e.Source.Kind != fingerprint.KindObserved {
			continue
		}
		image, ok := proven[e.ID]
		_, scanned := scannedOnly[e.ID]
		if !ok && !scanned {
			t.Errorf("observed signature %s is proven by no observation in expectedSignatures", e.ID)
		}
		if scanned && e.Weight >= honeypot.SharedSign {
			t.Errorf("signature %s, proven by no stored answers, weighs %v: a sign that heavy opens a verdict alone (%v)", e.ID, e.Weight, honeypot.SharedSign)
		}
		if ok && imageDigest(image) != imageDigest(e.Source.Image) {
			t.Errorf("observed signature %s names image %s, but the observation proving it is of %s", e.ID, e.Source.Image, image)
		}
	}
}

// imageDigest returns the content digest of an image reference
// ("repository:tag@sha256:..."), which names the image whatever tag or
// repository spelling is written before it.
func imageDigest(ref string) string {
	if at := strings.LastIndex(ref, "@"); at >= 0 {
		return ref[at+1:]
	}
	return ref
}

// TestRealServicesTripNoHoneypotSignature matches the answers of every
// stored observation of a real service, that is every observation not in
// expectedSignatures, against the honeypot signatures. None may match:
// a signature is written from what a honeypot sends and a real build of
// the product it imitates does not.
func TestRealServicesTripNoHoneypotSignature(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join("observations", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no observations found: %v", err)
	}
	for _, path := range files {
		name := filepath.Base(path)
		if _, honeypotProgram := expectedSignatures[name]; honeypotProgram {
			continue
		}
		obs, err := readObservation(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, a := range obs.Answers {
			data, err := output.Unquote(a.Data)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for _, s := range d.Signatures(a.Probe, data) {
				t.Errorf("%s: the %s answer matched honeypot signature %s", name, a.Probe, s.ID)
			}
		}
	}
}
