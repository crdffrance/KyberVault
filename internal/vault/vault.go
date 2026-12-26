// Package vault encrypts and restores local files and directories.
package vault

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"strings"

	"filippo.io/age"
	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/parano"
	"github.com/crdffrance/KyberVault/internal/ultra"
)

type Mode string

const (
	ModePassphrase  Mode = "passphrase"
	ModeHybrid      Mode = "hybrid"
	ModeParano      Mode = "parano"
	ModeUltraParano Mode = "ultra-parano"
)

type EncryptRequest struct {
	Sources     []string
	Destination string
	Mode        Mode
	Passphrase  string
	Recipient   string
	Recipients  []string // Additional post-quantum recipients, such as an offline recovery key.
	PadSize     bool
	Compress    bool
	SplitSize   int64  // Zero writes one file; otherwise a .kvparts directory.
	Recovery    bool   // Add Reed–Solomon repair data inside a split vault.
	KeyFile     string // Generated keyfile required together with a passphrase.
}

type DecryptRequest struct {
	Archive            string
	Destination        string
	Passphrase         string
	IdentityFile       string
	IdentityPassphrase string
	KeyFile            string
	SignaturePublicKey string // A trusted, independently obtained ML-DSA-65 public key.
}

// Inspect identifies a supported envelope from its header without unlocking it.
func Inspect(name string) (Mode, error) {
	file, _, err := openVaultArchive(name, true)
	if err != nil {
		return "", err
	}
	defer file.Close()
	mode, _, err := inspectEnvelope(bufio.NewReader(file))
	return mode, err
}

func inspectEnvelope(reader *bufio.Reader) (Mode, bool, error) {
	required, err := readKeyfileHeader(reader)
	if err != nil {
		return "", false, err
	}
	mode, err := inspect(reader)
	return mode, required, err
}

func inspect(reader *bufio.Reader) (Mode, error) {
	prefix, err := reader.Peek(8)
	if err != nil {
		return "", l10n.NewError("le fichier est vide ou ne peut pas être lu", "the file is empty or could not be read")
	}
	if ultra.IsHeader(prefix) {
		if err := ultra.ValidateHeader(reader); err != nil {
			return "", l10n.Errorf("en-tête Ultra Parano invalide : %w", "invalid Ultra Parano header: %w", err)
		}
		return ModeUltraParano, nil
	}
	if parano.IsHeader(prefix) {
		if err := parano.ValidateHeader(reader); err != nil {
			return "", l10n.Errorf("en-tête Parano invalide : %w", "invalid Parano header: %w", err)
		}
		return ModeParano, nil
	}

	var mode Mode
	headerRead := errors.New("en-tête lu")
	_, err = age.Decrypt(reader, ageIdentityFunc(func(stanzas []*age.Stanza) ([]byte, error) {
		var profileErr error
		mode, profileErr = ageMode(stanzas)
		if profileErr != nil {
			return nil, profileErr
		}
		return nil, headerRead
	}))
	if !errors.Is(err, headerRead) {
		return "", l10n.Errorf("format de coffre inconnu ou en-tête invalide : %w", "unknown vault format or invalid header: %w", err)
	}
	return mode, nil
}

// Encrypt writes a new archive on success. A pre-existing destination is never replaced.
func Encrypt(ctx context.Context, req EncryptRequest, progress func(Progress)) error {
	return classifySpaceError(encrypt(ctx, req, progress, availableBytes))
}

func encrypt(ctx context.Context, req EncryptRequest, progress func(Progress), space spaceProbe) (err error) {
	count := newMeter(ctx, progress)
	sources, err := selectedSources(req.Sources)
	if err != nil {
		return err
	}
	parent, target, err := destinationPath(req.Destination)
	if err != nil {
		return err
	}
	if req.SplitSize != 0 && !strings.HasSuffix(strings.ToLower(target), partsSuffix) {
		return l10n.NewError("un coffre fractionné doit finir par .kvparts", "a split vault must end in .kvparts")
	}
	if req.SplitSize == 0 && strings.HasSuffix(strings.ToLower(target), partsSuffix) {
		return l10n.NewError("réservez .kvparts aux coffres fractionnés", "reserve .kvparts for split vaults")
	}
	if req.Recovery && req.SplitSize == 0 {
		return l10n.NewError("la correction d’erreurs exige un coffre fractionné", "error correction requires a split vault")
	}
	for _, source := range sources {
		if !source.info.IsDir() {
			continue
		}
		nested, err := directoryContains(source.info, parent)
		if err != nil {
			return err
		}
		if nested {
			return l10n.NewError("choisissez une destination en dehors des dossiers à chiffrer", "choose a destination outside the folders to encrypt")
		}
	}
	if req.KeyFile != "" {
		if req.Mode == ModeHybrid || req.Recipient != "" || len(req.Recipients) != 0 {
			return l10n.NewError("le fichier-clé exige un coffre protégé par phrase seule", "the keyfile requires a passphrase-only vault")
		}
		req.Passphrase, err = effectiveKeyfilePhrase(req.Passphrase, req.KeyFile)
		if err != nil {
			return err
		}
	}
	recipients, err := encryptionRecipients(req)
	if err != nil {
		return err
	}
	total, minimumTar, err := sourceSize(ctx, sources)
	if err != nil {
		return err
	}
	if err := space.check(parent, minimumVaultBytes(req, minimumTar)); err != nil {
		return err
	}
	destination, err := newStage(parent, target)
	if err != nil {
		return err
	}
	defer destination.finish(&err)
	count.start(total)
	if req.SplitSize != 0 {
		if err := splitArchive(ctx, destination, req, recipients, sources, count, space); err != nil {
			return err
		}
		count.verify()
		return destination.publish(ctx)
	}
	file, err := destination.file()
	if err != nil {
		return err
	}
	written := &countingWriter{writer: file}
	err = writeEncryption(req, recipients, ctx, written, sources, count)
	if err == nil {
		count.progress.OutputBytes = written.size
		count.verify()
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return destination.publish(ctx)
}

func writeEncryption(req EncryptRequest, recipients []age.Recipient, ctx context.Context, file io.Writer, sources []source, count *meter) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.KeyFile != "" {
		if _, err := file.Write(keyfileVaultMagic[:]); err != nil {
			return err
		}
	}
	var outer *ultra.Writer
	if req.Mode == ModeUltraParano {
		var err error
		outer, err = ultra.NewWriter(file, req.Passphrase)
		if err != nil {
			return err
		}
		defer outer.Abort()
		file = outer
	}
	var pgp io.WriteCloser
	if req.Mode == ModeParano || req.Mode == ModeUltraParano {
		var err error
		pgp, err = parano.NewWriter(file, req.Passphrase)
		if err != nil {
			return err
		}
		file = pgp
	}
	ciphertext, err := age.Encrypt(file, recipients...)
	if err != nil {
		return err
	}
	plain := &countingWriter{writer: ciphertext}
	if req.Compress {
		if _, err := plain.Write(compressedPayloadMagic[:]); err != nil {
			return err
		}
		compressed := zlib.NewWriter(plain)
		tarBytes := &countingWriter{writer: compressed}
		if err := writeTar(ctx, tarBytes, sources, count); err != nil {
			return err
		}
		if err := compressed.Close(); err != nil {
			return err
		}
		if tarBytes.size > expandedArchiveLimit(plain.size) {
			return expandedArchiveError()
		}
	} else if err := writeTar(ctx, plain, sources, count); err != nil {
		return err
	}
	if req.PadSize {
		if err := writePadding(ctx, plain); err != nil {
			return err
		}
	}
	if err := ciphertext.Close(); err != nil {
		return err
	}
	if pgp != nil {
		if err := pgp.Close(); err != nil {
			return err
		}
	}
	if outer != nil {
		return outer.Close()
	}
	return nil
}

// Decrypt restores a new directory only after both TAR and ciphertext reach a
// verified end. The caller never gets a partially authenticated destination.
func Decrypt(ctx context.Context, req DecryptRequest, progress func(Progress)) error {
	return classifySpaceError(decrypt(ctx, req, progress, availableBytes))
}

func decrypt(ctx context.Context, req DecryptRequest, progress func(Progress), space spaceProbe) (err error) {
	count := newMeter(ctx, progress)
	input, ciphertextSize, err := openVaultArchive(req.Archive, true)
	if err != nil {
		return err
	}
	defer input.Close()
	signature, err := prepareSignature(req.Archive, req.SignaturePublicKey)
	if err != nil {
		return err
	}
	count.start(ciphertextSize)
	var ciphertext io.Reader = input
	if signature != nil {
		ciphertext = io.TeeReader(input, signature.digest)
	}
	// Reuse the bytes already read for header inspection without reopening
	// the path or hashing the same bytes twice.
	stream := count.reader(ciphertext)
	var header bytes.Buffer
	mode, requiresKeyFile, err := inspectEnvelope(bufio.NewReader(io.TeeReader(stream, &header)))
	if err != nil {
		return err
	}
	parent, target, err := destinationPath(req.Destination)
	if err != nil {
		return err
	}
	// Compression and padding hide the total restored size until unpacking.
	if err := space.check(parent, 1); err != nil {
		return err
	}
	destination, err := newStage(parent, target)
	if err != nil {
		return err
	}
	defer destination.finish(&err)
	bufferedCiphertext := bufio.NewReader(io.MultiReader(&header, stream))
	if _, err := readKeyfileHeader(bufferedCiphertext); err != nil {
		return err
	}
	if requiresKeyFile {
		if req.KeyFile == "" {
			return l10n.NewError("ce coffre exige son fichier-clé", "this vault requires its keyfile")
		}
		req.Passphrase, err = effectiveKeyfilePhrase(req.Passphrase, req.KeyFile)
		if err != nil {
			return err
		}
	} else if req.KeyFile != "" {
		return l10n.NewError("ce coffre n’utilise pas de fichier-clé", "this vault does not use a keyfile")
	}
	plain, pgp, ascon, err := openEncryption(ctx, req, mode, bufferedCiphertext)
	if err != nil {
		return err
	}
	if ascon != nil {
		defer ascon.Close()
	}
	archiveReader, finishPayload, closePayload, err := openPayload(plain, ciphertextSize)
	if err != nil {
		return err
	}
	defer closePayload()
	root, err := destination.directory()
	if err != nil {
		return err
	}
	restored, unpackErr := unpackTar(ctx, archiveReader, root, space)
	if err := errors.Join(unpackErr, root.Close()); err != nil {
		return l10n.Errorf("restauration interrompue : %w", "restoration interrupted: %w", err)
	}
	count.progress.OutputBytes = restored
	count.verify()
	if err := finishPayload(); err != nil {
		return l10n.Errorf("l’intégrité du coffre n’a pas pu être vérifiée : %w", "could not verify the vault’s integrity: %w", err)
	}
	if pgp != nil {
		if err := pgp.Finish(); err != nil {
			return l10n.Errorf("la couche Parano est incomplète ou altérée : %w", "the Parano layer is incomplete or damaged: %w", err)
		}
	}
	if ascon != nil {
		if err := ascon.Finish(); err != nil {
			return l10n.Errorf("la couche Ultra Parano est incomplète ou altérée : %w", "the Ultra Parano layer is incomplete or damaged: %w", err)
		}
	}
	if _, err := io.Copy(io.Discard, ciphertext); err != nil {
		return err
	}
	if signature != nil {
		if err := signature.finish(); err != nil {
			return l10n.Errorf("la signature du coffre est invalide : %w", "the vault signature is invalid: %w", err)
		}
	}
	return destination.publish(ctx)
}

func openEncryption(ctx context.Context, req DecryptRequest, mode Mode, ciphertext io.Reader) (io.Reader, *parano.Reader, *ultra.Reader, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	cascade := mode == ModeParano || mode == ModeUltraParano
	var ascon *ultra.Reader
	opened := false
	defer func() {
		if !opened && ascon != nil {
			_ = ascon.Close()
		}
	}()
	if mode == ModeUltraParano {
		if req.Passphrase == "" {
			return nil, nil, nil, l10n.NewError("le mode Ultra Parano exige la phrase du coffre", "Ultra Parano mode requires the vault passphrase")
		}
		var err error
		ascon, err = ultra.NewReader(ciphertext, req.Passphrase)
		if err != nil {
			return nil, nil, nil, l10n.Errorf("phrase Ultra Parano incorrecte ou couche externe altérée : %w", "incorrect Ultra Parano passphrase or damaged outer layer: %w", err)
		}
		ciphertext = ascon
		mode = ModeParano
	}
	var outer *parano.Reader
	if mode == ModeParano {
		if req.Passphrase == "" {
			return nil, nil, nil, l10n.NewError("le mode Parano exige la phrase du coffre", "Parano mode requires the vault passphrase")
		}
		var err error
		outer, err = parano.NewReader(ciphertext, req.Passphrase)
		if err != nil {
			return nil, nil, nil, l10n.Errorf("phrase Parano incorrecte ou couche externe altérée : %w", "incorrect Parano passphrase or damaged outer layer: %w", err)
		}
		ciphertext = outer
		mode = ModeHybrid
	}
	var identity age.Identity
	var err error
	if cascade {
		// The outer envelope does not reveal the inner age recipient profile.
		// Choose the appropriate credential only after age has parsed that profile.
		identity = ageIdentityFunc(func(stanzas []*age.Stanza) ([]byte, error) {
			profile, err := ageMode(stanzas)
			if err != nil {
				return nil, err
			}
			if profile == ModePassphrase {
				if req.IdentityFile != "" || req.IdentityPassphrase != "" {
					return nil, l10n.NewError("ce coffre utilise une phrase seule ; retirez la clé privée sélectionnée", "this vault uses a passphrase alone; remove the selected private key")
				}
				unlock, err := passphraseIdentity(req.Passphrase)
				if err != nil {
					return nil, err
				}
				return unlock.Unwrap(stanzas)
			}
			if req.IdentityFile == "" {
				return nil, l10n.NewError("ce coffre exige une clé privée post-quantique", "this vault requires a post-quantum private key")
			}
			unlock, err := loadIdentity(ctx, req.IdentityFile, req.IdentityPassphrase)
			if err != nil {
				return nil, err
			}
			return unlock.Unwrap(stanzas)
		})
	} else if mode == ModeHybrid {
		identity, err = loadIdentity(ctx, req.IdentityFile, req.IdentityPassphrase)
	} else {
		identity, err = passphraseIdentity(req.Passphrase)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if !cascade {
		identity = restrictIdentity(mode, identity)
	}
	reader, err := age.Decrypt(ciphertext, identity)
	if err != nil {
		return nil, nil, nil, l10n.Errorf("phrase ou clé incorrecte, ou coffre altéré : %w", "incorrect passphrase or key, or damaged vault: %w", err)
	}
	opened = true
	return ctxReader{ctx: ctx, reader: reader}, outer, ascon, nil
}
