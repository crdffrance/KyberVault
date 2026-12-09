package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/privatefs"
)

const payloadName = "payload"

type stage struct {
	parentPath string
	parent     *os.Root
	root       *os.Root
	name       string
	target     string
	committed  bool
}

func destinationPath(name string) (parent, base string, err error) {
	if name == "" {
		return "", "", l10n.NewError("choisissez une destination", "choose a destination")
	}
	absolute, err := filepath.Abs(name)
	if err != nil {
		return "", "", err
	}
	base = filepath.Base(absolute)
	if !portableComponent(base) {
		return "", "", l10n.Errorf("nom de destination incompatible : %q", "unsupported destination name: %q", base)
	}
	parent, err = filepath.EvalSymlinks(filepath.Dir(absolute))
	return parent, base, err
}

// Each operation writes under a private directory on the destination volume.
// The final publication uses a single exclusive rename, even for directories.
func newStage(parentPath, target string) (*stage, error) {
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return nil, err
	}
	if _, err := parent.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		parent.Close()
		if err == nil {
			return nil, l10n.Errorf("la destination %q existe déjà : %w", "the destination %q already exists: %w", target, fs.ErrExist)
		}
		return nil, err
	}

	name := ".kybervault-" + rand.Text()
	if err := privatefs.Mkdir(parent, parentPath, name); err != nil {
		parent.Close()
		return nil, err
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, errors.Join(err, parent.Remove(name), parent.Close())
	}
	return &stage{parentPath: parentPath, parent: parent, root: root, name: name, target: target}, nil
}

func (s *stage) file() (*os.File, error) {
	return s.root.OpenFile(payloadName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func (s *stage) directory() (*os.Root, error) {
	if err := s.root.Mkdir(payloadName, 0o700); err != nil {
		return nil, err
	}
	return s.root.OpenRoot(payloadName)
}

func (s *stage) publish(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := renameExclusive(s); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return l10n.Errorf("la destination %q existe déjà : %w", "the destination %q already exists: %w", s.target, err)
		}
		return l10n.Errorf("publication impossible : %w", "could not publish the result: %w", err)
	}
	s.committed = true
	return nil
}

func (s *stage) finish(result *error) {
	err := errors.Join(s.root.Close(), s.parent.RemoveAll(s.name), s.parent.Close())
	if !s.committed {
		*result = errors.Join(*result, err)
	}
}

func openRegular(root *os.Root, name string, previous fs.FileInfo) (*os.File, error) {
	if previous == nil {
		var err error
		previous, err = root.Lstat(name)
		if err != nil {
			return nil, err
		}
	}
	if isLink(previous) || !previous.Mode().IsRegular() {
		return nil, l10n.Errorf("fichier ordinaire requis : %q", "a regular file is required: %q", name)
	}
	file, err := root.OpenFile(name, os.O_RDONLY|sourceReadFlags, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && (isLink(info) || !info.Mode().IsRegular() || !os.SameFile(info, previous)) {
		err = l10n.Errorf("le fichier sélectionné a changé : %q", "the selected file has changed: %q", name)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func openLocalFile(name string) (*os.File, error) {
	if name == "" {
		return nil, l10n.NewError("choisissez un fichier", "choose a file")
	}
	absolute, err := filepath.Abs(name)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(absolute))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openRegular(root, filepath.Base(absolute), nil)
}
