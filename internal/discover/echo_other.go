//go:build !linux

package discover

import "fmt"

// explainEcho says why this system refused to open a socket for echo
// requests.
func explainEcho(err error) error {
	return fmt.Errorf("this system does not let the process send echo requests without privileges: %w", err)
}

// echoIDChecked reports whether a reply's identifier must match the one
// sent. Outside Linux a socket may be handed replies to other programs'
// requests, so it must.
const echoIDChecked = true
