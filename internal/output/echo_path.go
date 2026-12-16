package output

import (
	"errors"
	"io/fs"
)

// EchoPathError returns err with the file or folder it names repeated the
// way Echo repeats any word the user typed. A path reaches a message inside
// the error the system returns for it ("open <path>: no such file or
// directory"), and that error writes the path as it is, with a backslash of
// the user's own left single. Wrapped here, the path is shown as EchoQuoted
// shows it, so a typed path reads like every other typed word. An error that
// names no path is returned unchanged. errors.Is and errors.As still reach
// the original error.
func EchoPathError(err error) error {
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) {
		return err
	}
	return &echoedPathError{inner: pathErr}
}

// echoedPathError is a *fs.PathError whose message repeats the path through
// EchoQuoted.
type echoedPathError struct {
	inner *fs.PathError
}

// Error returns the operation, the echoed path and the reason, in the order
// the system's own message uses.
func (e *echoedPathError) Error() string {
	return e.inner.Op + " " + EchoQuoted(e.inner.Path) + ": " + e.inner.Err.Error()
}

// Unwrap returns the system's error, for errors.Is and errors.As.
func (e *echoedPathError) Unwrap() error { return e.inner }
