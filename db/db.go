// Package db embeds RaadMap's fingerprint database: one YAML file per
// service family. See docs/DATABASE.md for the schema and the source rules.
package db

import (
	"embed"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/probe"
)

// Files holds the database files compiled into the binary.
//
//go:embed *.yaml
var Files embed.FS

// Load validates and returns the embedded database.
func Load() (*fingerprint.DB, error) {
	return fingerprint.Load(Files, probe.IDs())
}
