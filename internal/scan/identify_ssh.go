package scan

import (
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe/sshmsg"
)

// infoSeparator joins the parts of a record's extra information.
const infoSeparator = "; "

// protocolLabel introduces a protocol version in a record's extra
// information, as in "protocol 2.0".
const protocolLabel = "protocol "

// sshInfo builds what an SSH port states before any sign-in. greeting is
// what the server said first; kexAnswer is its answer to the key exchange
// probe (the identification string again, then SSH_MSG_KEXINIT), or empty
// when that probe drew nothing. It also returns the short text for the
// record's version column: the comment field, when the server sent one,
// and the protocol version.
func sshInfo(greeting, kexAnswer []byte) (*output.SSHInfo, string) {
	id, rest, ok := sshmsg.ParseIdentification(kexAnswer)
	if !ok {
		id, _, ok = sshmsg.ParseIdentification(greeting)
		rest = nil
	}
	if !ok {
		return nil, ""
	}
	info := &output.SSHInfo{
		Protocol:        id.Protocol,
		Software:        id.Software,
		Comment:         id.Comment,
		Distribution:    id.Distribution,
		PackageRevision: id.PackageRevision,
	}
	if kex, err := sshmsg.ParseKexInit(rest); err == nil {
		info.KeyExchange = kex.KeyExchange
		info.HostKeys = kex.HostKeys
		// A server lists each kind of algorithm once per direction and
		// nearly always the same both ways; the report shows one list.
		info.Ciphers = sshmsg.Union(kex.CiphersIn, kex.CiphersOut)
		info.MACs = sshmsg.Union(kex.MACsIn, kex.MACsOut)
		info.Compression = sshmsg.Union(kex.CompressionIn, kex.CompressionOut)
	}
	var parts []string
	if id.Comment != "" {
		parts = append(parts, id.Comment)
	}
	parts = append(parts, protocolLabel+id.Protocol)
	return info, strings.Join(parts, infoSeparator)
}
