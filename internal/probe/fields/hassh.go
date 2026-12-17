package fields

import "github.com/cortextrace/raadmap/internal/probe/sshmsg"

// HASSHServer returns the server HASSH (sshmsg.KexInit.HASSHServer) of an
// SSH exchange: the server's identification string followed by its key
// exchange initialisation, as the ssh-kexinit probe records it. It reports
// false when the answer holds no whole initialisation.
func HASSHServer(data []byte) (string, bool) {
	_, rest, ok := sshmsg.ParseIdentification(data)
	if !ok {
		return "", false
	}
	k, err := sshmsg.ParseKexInit(rest)
	if err != nil {
		return "", false
	}
	return k.HASSHServer(), true
}
