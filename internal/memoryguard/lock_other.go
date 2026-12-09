//go:build !linux && !darwin && !windows

package memoryguard

func Lock([]byte) bool { return false }
func unlock([]byte)    {}
