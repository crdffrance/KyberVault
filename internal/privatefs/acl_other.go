//go:build !darwin && !windows

package privatefs

import "os"

func removeInheritedACL(_ *os.Root, _ string) error { return nil }
