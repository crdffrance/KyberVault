package memoryguard

import "runtime"

// Clear overwrites a mutable buffer before releasing its optional OS lock.
// It cannot erase immutable strings or copies made inside dependencies.
func Clear(b []byte, locked bool) {
	clear(b)
	runtime.KeepAlive(b)
	if locked {
		unlock(b)
	}
}
