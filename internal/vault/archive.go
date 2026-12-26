package vault

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/memoryguard"
)

func walkSources(ctx context.Context, sources []source, visit func(*os.Root, string, string, fs.FileInfo) error) error {
	names := make(archiveNames)
	for _, source := range sources {
		if err := walkSource(ctx, source, func(root *os.Root, relative, name string, info fs.FileInfo) error {
			if err := names.add(name, info.IsDir()); err != nil {
				return err
			}
			return visit(root, relative, name, info)
		}); err != nil {
			return err
		}
	}
	return nil
}

func walkSource(ctx context.Context, source source, visit func(*os.Root, string, string, fs.FileInfo) error) error {
	base := filepath.Base(source.path)
	rootPath, relative := filepath.Dir(source.path), base
	if source.info.IsDir() {
		rootPath, relative = source.path, "."
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Lstat(relative)
	if err != nil {
		return err
	}
	if !os.SameFile(info, source.info) {
		return l10n.Errorf("l’élément sélectionné a changé : %q", "the selected item has changed: %q", source.path)
	}
	if !source.info.IsDir() {
		return visit(root, relative, base, info)
	}

	return fs.WalkDir(root.FS(), ".", func(name string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		relative := filepath.FromSlash(name)
		info, err := root.Lstat(relative)
		if err != nil {
			return err
		}
		if err := supportedSource(info); err != nil {
			return l10n.Errorf("%q : %w", "%q: %w", path.Join(base, name), err)
		}
		archiveName, err := archivePath(path.Join(base, name), info.IsDir())
		if err != nil {
			return err
		}
		return visit(root, relative, archiveName, info)
	})
}

func sourceSize(ctx context.Context, sources []source) (total, minimumTar int64, err error) {
	// Reuse the progress scan. Every entry needs at least one header and
	// regular files occupy whole TAR blocks. PAX records can add more.
	minimumTar = 1024 // Two end markers.
	err = walkSources(ctx, sources, func(_ *os.Root, _, _ string, info fs.FileInfo) error {
		var size int64
		if info.Mode().IsRegular() {
			size = info.Size()
		}
		if size < 0 || size > math.MaxInt64-minimumTar-512-511 {
			return l10n.NewError("le lot est trop volumineux", "the selection is too large")
		}
		total += size
		minimumTar += 512 + (size+511)/512*512
		return nil
	})
	return total, minimumTar, err
}

func writeTar(ctx context.Context, writer io.Writer, sources []source, progress *meter) error {
	archive := tar.NewWriter(writer)
	buffer, release := memoryguard.Buffer(32 * 1024)
	defer release()
	err := walkSources(ctx, sources, func(root *os.Root, relative, name string, info fs.FileInfo) error {
		if info.IsDir() {
			return archive.WriteHeader(&tar.Header{Name: name + "/", Mode: 0o700, Typeflag: tar.TypeDir, Format: tar.FormatPAX})
		}
		return writeTarFile(archive, root, relative, name, info, progress, buffer)
	})
	if err != nil {
		return err
	}
	return archive.Close()
}

func writeTarFile(archive *tar.Writer, root *os.Root, relative, name string, info fs.FileInfo, progress *meter, buffer []byte) error {
	file, err := openRegular(root, relative, info)
	if err != nil {
		return err
	}
	defer file.Close()

	header := &tar.Header{
		Name: name, Mode: 0o600, Size: info.Size(), Typeflag: tar.TypeReg, Format: tar.FormatPAX,
	}
	// Retain the ability to run selected binaries without restoring broader
	// source permissions (including group/world access or special bits).
	if info.Mode().Perm()&0o111 != 0 {
		header.Mode = 0o700
	}
	if err := archive.WriteHeader(header); err != nil {
		return err
	}
	counted := progress.reader(file)
	size, err := copyPlaintext(archive, counted, buffer)
	if err != nil {
		return err
	}
	current, err := file.Stat()
	if err != nil {
		return err
	}
	if size != info.Size() || !current.ModTime().Equal(info.ModTime()) {
		return l10n.Errorf("le fichier a changé pendant le chiffrement : %q", "the file changed during encryption: %q", name)
	}
	return nil
}

func unpackTar(ctx context.Context, input io.Reader, destination *os.Root, space spaceProbe) (int64, error) {
	archive := tar.NewReader(input)
	names := make(archiveNames)
	var restored int64
	buffer, release := memoryguard.Buffer(32 * 1024)
	defer release()
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		header, err := archive.Next()
		if err == io.EOF {
			if len(names) == 0 {
				return 0, l10n.NewError("ce coffre ne contient aucun fichier ni dossier", "this vault contains no files or folders")
			}
			return restored, nil
		}
		if err != nil {
			return 0, err
		}
		if err := unpackEntry(archive, header, names, destination, buffer, space); err != nil {
			return 0, err
		}
		if header.Typeflag == tar.TypeReg {
			restored = addSpace(restored, header.Size)
		}
	}
}

func unpackEntry(archive *tar.Reader, header *tar.Header, names archiveNames, destination *os.Root, buffer []byte, space spaceProbe) error {
	directory := header.Typeflag == tar.TypeDir
	if !directory && header.Typeflag != tar.TypeReg {
		return l10n.Errorf("type de fichier interdit dans le coffre : %q", "file type not allowed in the vault: %q", header.Name)
	}
	for attribute := range header.PAXRecords {
		if strings.HasPrefix(attribute, "GNU.sparse.") {
			return l10n.NewError("les fichiers TAR creux ne sont pas pris en charge", "sparse TAR files are not supported")
		}
	}
	name, err := archivePath(header.Name, directory)
	if err != nil {
		return err
	}
	if err := names.add(name, directory); err != nil {
		return err
	}
	relative := filepath.FromSlash(name)
	if directory {
		return destination.MkdirAll(relative, 0o700)
	}
	// The vault doesn't advertise an extracted size. Check each decoded
	// entry just before writing it, including in compressed vaults.
	if err := space.check(destination.Name(), header.Size); err != nil {
		return err
	}
	if err := destination.MkdirAll(filepath.Dir(relative), 0o700); err != nil {
		return err
	}
	mode := fs.FileMode(0o600)
	if header.Mode&0o111 != 0 {
		mode = 0o700
	}
	file, err := destination.OpenFile(relative, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, copyErr := copyPlaintext(file, archive, buffer)
	if copyErr == nil {
		copyErr = file.Sync()
	}
	return errors.Join(copyErr, file.Close())
}

func copyPlaintext(dst io.Writer, src io.Reader, buffer []byte) (int64, error) {
	defer clear(buffer)
	// Hide ReadFrom and WriteTo so CopyBuffer always uses the supplied buffer.
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, buffer)
}

// TAR can end before the enclosing authentication tag. Continue reading the
// decrypted stream and only accept zero padding after the TAR end markers.
func verifyArchiveEnd(reader io.Reader) error {
	var block [32 * 1024]byte
	defer clear(block[:])
	for {
		n, err := reader.Read(block[:])
		for _, value := range block[:n] {
			if value != 0 {
				return l10n.NewError("données supplémentaires après la fin du TAR", "extra data after the end of the TAR archive")
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
