//go:build linux || darwin

package memoryguard

import "golang.org/x/sys/unix"

// Lock asks the OS to keep a small secret-bearing buffer out of swap.
// It can fail under the user's memory-lock limit; callers must still wipe it.
func Lock(b []byte) bool {
	return len(b) != 0 && unix.Mlock(b) == nil
}

func unlock(b []byte) {
	_ = unix.Munlock(b)
}
