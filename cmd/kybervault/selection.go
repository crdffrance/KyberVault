package main

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/vault"
)

type incomingSelection struct {
	sources []string
	archive string
	mode    vault.Mode
}

func resolveSelection(paths []string) (incomingSelection, error) {
	var archive string
	var expectedMode vault.Mode
	archiveCount := 0
	for _, name := range paths {
		info, err := os.Lstat(name)
		if err != nil {
			return incomingSelection{}, l10n.Errorf("impossible de lire la sélection %q : %w", "could not read selected item %q: %w", name, err)
		}
		if info.IsDir() && vault.IsParts(name) {
			archiveCount++
			archive = name
			expectedMode = ""
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}

		base := strings.ToLower(filepath.Base(name))
		switch {
		case strings.HasSuffix(base, ".key.age"):
			return incomingSelection{}, l10n.Errorf(
				"%q est une sauvegarde de clé. Sélectionnez-la dans le champ de clé lors du déchiffrement d’un coffre",
				"%q is a key backup. Select it in the key field when decrypting a vault",
				filepath.Base(name),
			)
		case strings.HasSuffix(base, ".age.pgp.ascon"):
			expectedMode = vault.ModeUltraParano
		case strings.HasSuffix(base, ".age.pgp"):
			expectedMode = vault.ModeParano
		case strings.HasSuffix(base, ".age"):
			expectedMode = vault.ModeHybrid
		default:
			// A lone renamed archive can still be opened by its age header.
			if len(paths) == 1 {
				if mode, err := vault.Inspect(name); err == nil {
					return incomingSelection{archive: name, mode: mode}, nil
				}
			}
			continue
		}
		archiveCount++
		archive = name
	}

	if archiveCount == 0 {
		sources, err := vault.NormalizeSources(paths)
		return incomingSelection{sources: sources}, err
	}
	if archiveCount < len(paths) {
		return incomingSelection{}, l10n.NewError("sélectionnez le coffre séparément des fichiers et dossiers à chiffrer", "select the vault separately from the files and folders to encrypt")
	}
	if archiveCount > 1 {
		return incomingSelection{}, l10n.NewError("sélectionnez un seul coffre à déchiffrer à la fois", "select one vault to decrypt at a time")
	}

	mode, err := vault.Inspect(archive)
	if err != nil {
		return incomingSelection{}, l10n.Errorf("impossible d’ouvrir le coffre %q : %w", "could not open vault %q: %w", filepath.Base(archive), err)
	}
	if expectedMode != "" && mode != expectedMode && !(expectedMode == vault.ModeHybrid && mode == vault.ModePassphrase) {
		return incomingSelection{}, l10n.Errorf("l’extension de %q ne correspond pas à l’en-tête du coffre", "the extension of %q does not match the vault header", filepath.Base(archive))
	}
	return incomingSelection{archive: archive, mode: mode}, nil
}
