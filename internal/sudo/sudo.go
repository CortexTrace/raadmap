// Package sudo tells whether RaadMap runs as root on behalf of another user
// through sudo. The commands that download data ("vuln update" and "vendor
// update") need no privileges, and under sudo they would write files owned
// by root into the folders of the user who ran them, so they refuse.
package sudo

import "fmt"

// Variables sudo sets for the command it runs, naming the user who ran it.
const (
	uidEnv  = "SUDO_UID"
	userEnv = "SUDO_USER"
)

// rootUID is the user id of root.
const rootUID = 0

// Elevated reports whether the program runs as root (euid is its effective
// user id) on behalf of a user who ran it through sudo, which getenv tells
// by the variables sudo sets.
func Elevated(euid int, getenv func(string) string) bool {
	return euid == rootUID && (getenv(uidEnv) != "" || getenv(userEnv) != "")
}

// Refusal is the error a command that needs no privileges returns when it
// is run through sudo. command is the command as the user types it, such
// as "raadmap vuln update".
func Refusal(command string) error {
	return fmt.Errorf("%s needs no special privileges and is refused under sudo, where it would leave files owned by root in your folders. Run %q as yourself, without sudo", command, command)
}
