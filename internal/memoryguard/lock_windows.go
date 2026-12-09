//go:build windows

package memoryguard

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Lock asks Windows to keep a small secret-bearing buffer in physical memory.
func Lock(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	err := windows.VirtualLock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	runtime.KeepAlive(b)
	return err == nil
}

func unlock(b []byte) {
	if len(b) == 0 {
		return
	}
	_ = windows.VirtualUnlock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	runtime.KeepAlive(b)
}
