// Package vault encrypts and restores local files and directories.
package vault

import (
	"bufio"
	"context"
	"errors"
	"io"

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
}

type DecryptRequest struct {
	Archive            string
	Destination        string
	Passphrase         string
	IdentityFile       string
	IdentityPassphrase string
	SignaturePublicKey string // A trusted, independently obtained ML-DSA-65 public key.
}

// Inspect identifies a supported envelope from its header without unlocking it.
func Inspect(name string) (Mode, error) {
	file, err := openLocalFile(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return inspect(bufio.NewReader(file))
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
func Encrypt(ctx context.Context, req EncryptRequest, progress func(Progress)) (err error) {
	count := newMeter(ctx, progress)
	sources, err := selectedSources(req.Sources)
	if err != nil {
		return err
	}
	parent, target, err := destinationPath(req.Destination)
	if err != nil {
		return err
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
	recipients, err := encryptionRecipients(req)
	if err != nil {
		return err
	}
	total, err := sourceSize(ctx, sources)
	if err != nil {
		return err
	}
	destination, err := newStage(parent, target)
	if err != nil {
		return err
	}
	defer destination.finish(&err)
	file, err := destination.file()
	if err != nil {
		return err
	}
	count.start(total)
	err = writeEncryption(req, recipients, ctx, file, sources, count)
	if err == nil {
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
	var outer io.WriteCloser
	if req.Mode == ModeUltraParano {
		var err error
		outer, err = ultra.NewWriter(file, req.Passphrase)
		if err != nil {
			return err
		}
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
	if err := writeTar(ctx, plain, sources, count); err != nil {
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
func Decrypt(ctx context.Context, req DecryptRequest, progress func(Progress)) (err error) {
	count := newMeter(ctx, progress)
	input, err := openLocalFile(req.Archive)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	signature, err := prepareSignature(req.Archive, req.SignaturePublicKey)
	if err != nil {
		return err
	}
	mode, err := inspect(bufio.NewReader(ctxReader{ctx: ctx, reader: input}))
	if err != nil {
		return err
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return err
	}
	parent, target, err := destinationPath(req.Destination)
	if err != nil {
		return err
	}
	destination, err := newStage(parent, target)
	if err != nil {
		return err
	}
	defer destination.finish(&err)
	count.start(info.Size())
	var ciphertext io.Reader = input
	if signature != nil {
		ciphertext = io.TeeReader(input, signature.digest)
	}
	plain, pgp, ascon, err := openEncryption(ctx, req, mode, count.reader(ciphertext))
	if err != nil {
		return err
	}
	root, err := destination.directory()
	if err != nil {
		return err
	}
	if err := errors.Join(unpackTar(ctx, plain, root), root.Close()); err != nil {
		return l10n.Errorf("restauration interrompue : %w", "restoration interrupted: %w", err)
	}
	count.verify()
	if err := verifyArchiveEnd(plain); err != nil {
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
	if signature != nil {
		if _, err := io.Copy(io.Discard, ciphertext); err != nil {
			return err
		}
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
	return ctxReader{ctx: ctx, reader: reader}, outer, ascon, nil
}
