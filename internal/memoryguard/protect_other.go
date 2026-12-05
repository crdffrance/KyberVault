//go:build !linux && !darwin

package memoryguard

// ProtectProcess has no portable process-wide memory-locking equivalent here.
func ProtectProcess() {}
