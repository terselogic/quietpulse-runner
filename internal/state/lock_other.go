//go:build !unix

package state

import "errors"

// ErrLocked is returned when another process holds the state file lock.
var ErrLocked = errors.New("state file is locked")

// Lock is a no-op on non-Unix platforms where flock is unavailable.
func Lock(_ string) (func(), error) {
	return func() {}, nil
}

func syncDir(_ string) {}
