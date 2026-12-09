// Package privatefs creates directories whose contents are private to the user.
package privatefs

import (
	"crypto/rand"
	"os"
	"path/filepath"
)

func TempDir(directory, prefix string) (string, error) {
	if directory == "" {
		directory = os.TempDir()
	}
	directory, err := filepath.Abs(directory)
	if err != nil {
		return "", err
	}
	parent, err := os.OpenRoot(directory)
	if err != nil {
		return "", err
	}
	defer parent.Close()
	name := prefix + rand.Text()
	if err := Mkdir(parent, directory, name); err != nil {
		return "", err
	}
	return filepath.Join(directory, name), nil
}
