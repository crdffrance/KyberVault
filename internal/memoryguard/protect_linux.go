//go:build linux

package memoryguard

import "golang.org/x/sys/unix"

// ProtectProcess disables core dumps and ordinary same-user ptrace access where
// Linux permits it. Go and GUI strings can still leave copies in the heap.
func ProtectProcess() {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
