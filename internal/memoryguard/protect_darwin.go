//go:build darwin

package memoryguard

import "golang.org/x/sys/unix"

// ProtectProcess prevents the OS from writing a core dump after a crash.
// This does not erase immutable Go or Fyne string copies from live memory.
func ProtectProcess() {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}
