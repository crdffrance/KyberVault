package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/crdffrance/KyberVault/internal/l10n"
)

const (
	partsSuffix      = ".kvparts"
	partsFormat      = "kybervault-parts-v1"
	partsManifest    = "manifest.json"
	maxParts         = 10000
	maxPartsManifest = 2 << 20
	minPartSize      = 1 << 20
	maxPartSize      = int64(4) << 30
)

type partRecord struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type partsIndex struct {
	Format   string       `json:"format"`
	PartSize int64        `json:"part_size"`
	Size     int64        `json:"size"`
	Parts    []partRecord `json:"parts"`
}

func partName(index int) string { return fmt.Sprintf("%06d.part", index+1) }

type partsWriter struct {
	root          *os.Root
	index         partsIndex
	active        *os.File
	hash          hash.Hash
	size          int64
	manifestBytes int64
}

func newPartsWriter(root *os.Root, partSize int64) (*partsWriter, error) {
	if partSize < minPartSize || partSize > maxPartSize {
		return nil, l10n.NewError("taille de partie invalide (1 Mio à 4 Gio)", "invalid part size (1 MiB to 4 GiB)")
	}
	return &partsWriter{root: root, index: partsIndex{Format: partsFormat, PartSize: partSize}}, nil
}

func (w *partsWriter) start() error {
	if len(w.index.Parts) == maxParts {
		return l10n.NewError("trop de parties dans le coffre", "too many vault parts")
	}
	file, err := w.root.OpenFile(partName(len(w.index.Parts)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	w.active, w.hash, w.size = file, sha256.New(), 0
	return nil
}

func (w *partsWriter) end() error {
	if w.active == nil {
		return nil
	}
	err := errors.Join(w.active.Sync(), w.active.Close())
	if err == nil {
		w.index.Parts = append(w.index.Parts, partRecord{Size: w.size, SHA256: hex.EncodeToString(w.hash.Sum(nil))})
	}
	w.active = nil
	return err
}

func (w *partsWriter) Write(p []byte) (int, error) {
	var written int
	for len(p) > 0 {
		if w.active == nil {
			if err := w.start(); err != nil {
				return written, err
			}
		}
		length := min(int64(len(p)), w.index.PartSize-w.size)
		n, err := w.active.Write(p[:length])
		if n > 0 {
			_, _ = w.hash.Write(p[:n])
			w.size += int64(n)
			w.index.Size += int64(n)
			written += n
			p = p[n:]
		}
		if err != nil {
			return written, err
		}
		if int64(n) != length {
			return written, io.ErrShortWrite
		}
		if w.size == w.index.PartSize {
			if err := w.end(); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func (w *partsWriter) Close() error {
	if err := w.end(); err != nil {
		return err
	}
	if len(w.index.Parts) == 0 {
		return errors.New("empty split vault")
	}
	content, err := json.Marshal(w.index)
	if err != nil {
		return err
	}
	if len(content) > maxPartsManifest {
		return errors.New("split vault manifest is too large")
	}
	file, err := w.root.OpenFile(partsManifest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	w.manifestBytes = int64(len(content)) + 1
	_, err = file.Write(append(content, '\n'))
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

type partsReader struct {
	root       *os.Root
	index      partsIndex
	part       int
	active     *os.File
	hash       hash.Hash
	partBytes  int64
	verifyHash bool
}

func openParts(name string, verifyHash bool) (*partsReader, int64, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, 0, err
	}
	if !info.IsDir() || isLink(info) {
		return nil, 0, l10n.NewError("dossier de parties requis", "a vault parts directory is required")
	}
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, 0, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, 0, errors.New("split vault directory changed")
	}
	manifest, err := openRegular(root, partsManifest, nil)
	if err != nil {
		root.Close()
		return nil, 0, err
	}
	content, readErr := io.ReadAll(io.LimitReader(manifest, maxPartsManifest+1))
	err = errors.Join(readErr, manifest.Close())
	if err != nil || len(content) > maxPartsManifest {
		root.Close()
		return nil, 0, errors.New("invalid split vault manifest")
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	var index partsIndex
	if err := decoder.Decode(&index); err != nil {
		root.Close()
		return nil, 0, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		root.Close()
		return nil, 0, errors.New("extra data in split vault manifest")
	}
	if err := validateParts(index); err != nil {
		root.Close()
		return nil, 0, err
	}
	return &partsReader{root: root, index: index, verifyHash: verifyHash}, index.Size, nil
}

func validateParts(index partsIndex) error {
	if index.Format != partsFormat || index.PartSize < minPartSize || index.PartSize > maxPartSize || len(index.Parts) == 0 || len(index.Parts) > maxParts {
		return errors.New("invalid split vault layout")
	}
	var total int64
	for i, part := range index.Parts {
		if part.Size <= 0 || part.Size > index.PartSize || i+1 < len(index.Parts) && part.Size != index.PartSize || len(part.SHA256) != 64 {
			return errors.New("invalid split vault part")
		}
		if _, err := hex.DecodeString(part.SHA256); err != nil {
			return err
		}
		if total > int64(maxParts)*maxPartSize-part.Size {
			return errors.New("split vault is too large")
		}
		total += part.Size
	}
	if total != index.Size {
		return errors.New("split vault size mismatch")
	}
	return nil
}

func (r *partsReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for r.part < len(r.index.Parts) {
		if r.active == nil {
			var err error
			r.active, err = openRegular(r.root, partName(r.part), nil)
			if err != nil {
				return 0, err
			}
			r.hash, r.partBytes = sha256.New(), 0
		}
		n, err := r.active.Read(p)
		if n > 0 {
			r.partBytes += int64(n)
			_, _ = r.hash.Write(p[:n])
			if r.partBytes > r.index.Parts[r.part].Size {
				return 0, errors.New("split vault part grew")
			}
			return n, nil
		}
		if err != io.EOF {
			return 0, err
		}
		closeErr := r.active.Close()
		r.active = nil
		if closeErr != nil || r.partBytes != r.index.Parts[r.part].Size || r.verifyHash && hex.EncodeToString(r.hash.Sum(nil)) != r.index.Parts[r.part].SHA256 {
			return 0, errors.New("split vault part is missing or damaged")
		}
		r.part++
	}
	return 0, io.EOF
}

func (r *partsReader) Close() error {
	if r.active != nil {
		return errors.Join(r.active.Close(), r.root.Close())
	}
	return r.root.Close()
}

// openVaultArchive streams a regular vault or a split vault without assembling
// another full-sized ciphertext file. The split manifest is transport metadata;
// the encryption tag remains the final authority for plaintext integrity.
func openVaultArchive(name string, verifyHash bool) (io.ReadCloser, int64, error) {
	if strings.HasSuffix(strings.ToLower(name), partsSuffix) {
		raw, size, err := openParts(name, false)
		if err != nil {
			return nil, 0, err
		}
		return openSplitWithRecovery(raw, size, verifyHash)
	}
	file, err := openLocalFile(name)
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	return file, info.Size(), nil
}

func openSplitWithRecovery(raw *partsReader, size int64, verifyHash bool) (io.ReadCloser, int64, error) {
	recovery, err := openRegular(raw.root, recoveryFileName, nil)
	if errors.Is(err, os.ErrNotExist) {
		raw.verifyHash = verifyHash
		return raw, size, nil
	}
	if err != nil {
		raw.Close()
		return nil, 0, err
	}
	reader, err := openRecovered(raw, size, recovery)
	if err != nil {
		raw.Close()
		return nil, 0, err
	}
	return reader, size, nil
}

func splitArchive(ctx context.Context, destination *stage, req EncryptRequest, recipients []age.Recipient, sources []source, count *meter, space spaceProbe) error {
	root, err := destination.directory()
	if err != nil {
		return err
	}
	writer, err := newPartsWriter(root, req.SplitSize)
	if err != nil {
		root.Close()
		return err
	}
	err = writeEncryption(req, recipients, ctx, writer, sources, count)
	if err == nil {
		err = writer.Close()
		count.progress.OutputBytes = writer.index.Size + writer.manifestBytes
	} else if writer.active != nil {
		err = errors.Join(err, writer.active.Close())
	}
	if err == nil && req.Recovery {
		// Once the split stream has closed the exact parity size is known.
		if err := space.check(destination.parentPath, recoveryBytes(writer.index.Size)); err != nil {
			return errors.Join(err, root.Close())
		}
		bundlePath := filepath.Join(destination.parentPath, destination.name, payloadName)
		raw, size, openErr := openParts(bundlePath, true)
		if openErr != nil {
			err = openErr
		} else {
			parity, createErr := root.OpenFile(recoveryFileName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if createErr == nil {
				count.startRecovery(size)
				written := &countingWriter{writer: parity}
				createErr = writeRecovery(ctx, count.reader(raw), size, written)
				count.progress.OutputBytes += written.size
				if createErr == nil {
					createErr = parity.Sync()
				}
				createErr = errors.Join(createErr, parity.Close())
			}
			err = errors.Join(createErr, raw.Close())
		}
	}
	return errors.Join(err, root.Close())
}

// IsParts identifies a split vault directory by its suffix and regular
// manifest, without trusting the manifest contents until Inspect opens it.
func IsParts(name string) bool {
	if !strings.HasSuffix(strings.ToLower(filepath.Base(name)), partsSuffix) {
		return false
	}
	info, err := os.Lstat(name)
	return err == nil && info.IsDir() && !isLink(info)
}
