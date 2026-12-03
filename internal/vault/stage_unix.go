//go:build darwin || linux

package vault

import (
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

const sourceReadFlags = unix.O_NOFOLLOW | unix.O_NONBLOCK

func isLink(info fs.FileInfo) bool {
	return info.Mode()&fs.ModeSymlink != 0
}

func mkdirPrivate(parent *os.Root, _ string, name string) error {
	return parent.Mkdir(name, 0o700)
}

func renameExclusive(stage *stage) error {
	from, err := stage.root.Open(".")
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := stage.parent.Open(".")
	if err != nil {
		return err
	}
	defer to.Close()
	return renameAtExclusive(int(from.Fd()), payloadName, int(to.Fd()), stage.target)
}
