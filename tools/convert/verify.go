package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/fingerprint/sample"
	"github.com/cortextrace/raadmap/internal/probe"
)

// verify loads every converted entry with RaadMap's own loader and matcher,
// wraps each example text in the answer of the probe the entry is written
// for, and keeps an entry only when the matcher finds it in every one of
// its examples with the version the example expects. An entry the loader
// refuses, or that misses an example, is left out and reported.
func (s *entrySet) verify(rep *Report) error {
	for {
		dir, err := os.MkdirTemp("", "raadmap-convert-")
		if err != nil {
			return err
		}
		for _, f := range s.files {
			raw, err := yaml.Marshal(f)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, f.Family+".yaml"), raw, 0o600); err != nil {
				return err
			}
		}
		d, err := fingerprint.Load(os.DirFS(dir), probe.IDs())
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			return rmErr
		}
		if err != nil {
			if s.dropRefused(err, rep) {
				continue
			}
			return err
		}
		s.dropMissed(d, rep)
		return nil
	}
}

// dropRefused removes every entry the loader's error names and reports
// whether it removed any.
func (s *entrySet) dropRefused(err error, rep *Report) bool {
	msg := err.Error()
	removed := false
	for _, f := range s.files {
		kept := f.Fingerprints[:0]
		for _, e := range f.Fingerprints {
			if strings.Contains(msg, fmt.Sprintf("fingerprint %q", e.ID)) {
				rep.drop(fileOf(e), "the loader refuses it")
				rep.unkeep(fileOf(e))
				removed = true
				continue
			}
			kept = append(kept, e)
		}
		f.Fingerprints = kept
	}
	return removed
}

// dropMissed removes every entry that misses one of its examples.
func (s *entrySet) dropMissed(d *fingerprint.DB, rep *Report) {
	for _, f := range s.files {
		kept := f.Fingerprints[:0]
		for _, e := range f.Fingerprints {
			if why := checkExamples(d, e); why != "" {
				rep.drop(fileOf(e), why)
				rep.unkeep(fileOf(e))
				continue
			}
			kept = append(kept, e)
		}
		f.Fingerprints = kept
	}
}

// fileOf returns the source file an entry was converted from.
func fileOf(e outEntry) string {
	name, _, _ := strings.Cut(e.Source.Detail, ",")
	return name
}

// checkExamples returns why entry e misses one of its examples, or "".
func checkExamples(d *fingerprint.DB, e outEntry) string {
	for _, ex := range e.examples {
		answer, ok := sample.Wrap(e.Probe, e.Part, ex.Text)
		if !ok {
			return "an example cannot be put in the answer RaadMap reads"
		}
		if e.Honeypot != "" {
			if !slices.ContainsFunc(d.Signatures(e.Probe, answer), func(sig fingerprint.Signature) bool { return sig.ID == e.ID }) {
				return "the signature misses one of its examples"
			}
			continue
		}
		found := false
		for _, r := range d.MatchAll(e.Probe, answer) {
			if r.ID != e.ID {
				continue
			}
			found = true
			if ex.Version != "" && r.Version != strings.Join(strings.Fields(ex.Version), " ") {
				return fmt.Sprintf("an example gives version %q, not %q", r.Version, ex.Version)
			}
		}
		if !found {
			return "RaadMap's matcher does not find it in an example"
		}
	}
	return ""
}
