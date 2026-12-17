package sshmsg

import (
	"crypto/md5" //nolint:gosec // HASSH is defined over MD5; it names a set of algorithm lists and protects nothing.
	"encoding/hex"
	"strings"
)

// HASSHServer returns the server HASSH of a key exchange initialisation:
// the MD5 digest, in lower-case hex, of the key exchange methods, the
// encryption, integrity and compression algorithms for data the server
// sends, each list joined by commas and the four joined by semicolons.
// Two servers built on the same SSH library with the same settings give
// the same value, so it names the library and its configuration rather
// than the host, which is how a honeypot built on a particular library
// is recognised.
func (k KexInit) HASSHServer() string {
	text := strings.Join([]string{
		strings.Join(k.KeyExchange, ","),
		strings.Join(k.CiphersOut, ","),
		strings.Join(k.MACsOut, ","),
		strings.Join(k.CompressionOut, ","),
	}, ";")
	sum := md5.Sum([]byte(text)) //nolint:gosec // see the import.
	return hex.EncodeToString(sum[:])
}
