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
)

type Mode string

const (
	ModePassphrase Mode = "passphrase"
	ModeHybrid     Mode = "hybrid"
	ModeParano     Mode = "parano"
)

type EncryptRequest struct {
	Sources     []string
	Destination string
	Mode        Mode
	Passphrase  string
	Recipient   string
}

type DecryptRequest struct {
	Archive            string
	Destination        string
	Passphrase         string
	IdentityFile       string
	IdentityPassphrase string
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
	prefix, err := reader.Peek(1)
	if err != nil {
		return "", l10n.NewError("le fichier est vide ou ne peut pas être lu", "the file is empty or could not be read")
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
	recipient, err := encryptionRecipient(req)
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
	err = writeEncryption(req, recipient, ctx, file, sources, count)
	if err == nil {
		count.verify()
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return destination.publish(ctx)
}

func writeEncryption(req EncryptRequest, recipient age.Recipient, ctx context.Context, file io.Writer, sources []source, count *meter) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var outer io.WriteCloser
	if req.Mode == ModeParano {
		var err error
		outer, err = parano.NewWriter(file, req.Passphrase)
		if err != nil {
			return err
		}
		file = outer
	}
	ciphertext, err := age.Encrypt(file, recipient)
	if err != nil {
		return err
	}
	if err := writeTar(ctx, ciphertext, sources, count); err != nil {
		return err
	}
	if err := ciphertext.Close(); err != nil {
		return err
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
	plain, outer, err := openEncryption(ctx, req, mode, count.reader(input))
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
	if outer != nil {
		if err := outer.Finish(); err != nil {
			return l10n.Errorf("la couche Parano est incomplète ou altérée : %w", "the Parano layer is incomplete or damaged: %w", err)
		}
	}
	return destination.publish(ctx)
}

func openEncryption(ctx context.Context, req DecryptRequest, mode Mode, ciphertext io.Reader) (io.Reader, *parano.Reader, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var outer *parano.Reader
	if mode == ModeParano {
		if req.Passphrase == "" || req.IdentityFile == "" {
			return nil, nil, l10n.NewError("le mode Parano exige la phrase du coffre et la clé privée", "Parano mode requires both the vault passphrase and the private key")
		}
		var err error
		outer, err = parano.NewReader(ciphertext, req.Passphrase)
		if err != nil {
			return nil, nil, l10n.Errorf("phrase Parano incorrecte ou couche externe altérée : %w", "incorrect Parano passphrase or damaged outer layer: %w", err)
		}
		ciphertext = outer
		mode = ModeHybrid
	}
	var identity age.Identity
	var err error
	if mode == ModeHybrid {
		identity, err = loadIdentity(ctx, req.IdentityFile, req.IdentityPassphrase)
	} else {
		identity, err = passphraseIdentity(req.Passphrase)
	}
	if err != nil {
		return nil, nil, err
	}
	reader, err := age.Decrypt(ciphertext, restrictIdentity(mode, identity))
	if err != nil {
		return nil, nil, l10n.Errorf("phrase ou clé incorrecte, ou coffre altéré : %w", "incorrect passphrase or key, or damaged vault: %w", err)
	}
	return ctxReader{ctx: ctx, reader: reader}, outer, nil
}
