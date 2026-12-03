package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/crdffrance/KyberVault/internal/vault"
)

type incomingSelection struct {
	sources []string
	archive string
	mode    vault.Mode
}

func resolveSelection(paths []string) (incomingSelection, error) {
	var archive string
	var expectsParano bool
	archiveCount := 0
	for _, name := range paths {
		info, err := os.Lstat(name)
		if err != nil {
			return incomingSelection{}, fmt.Errorf("impossible de lire la sélection %q : %w", name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}

		base := strings.ToLower(filepath.Base(name))
		switch {
		case strings.HasSuffix(base, ".key.age"):
			return incomingSelection{}, fmt.Errorf("%q est une sauvegarde de clé. Sélectionnez-la dans le champ de clé lors du déchiffrement d’un coffre", filepath.Base(name))
		case strings.HasSuffix(base, ".age.pgp"):
			expectsParano = true
		case strings.HasSuffix(base, ".age"):
			expectsParano = false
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
		return incomingSelection{}, errors.New("sélectionnez le coffre séparément des fichiers et dossiers à chiffrer")
	}
	if archiveCount > 1 {
		return incomingSelection{}, errors.New("sélectionnez un seul coffre à déchiffrer à la fois")
	}

	mode, err := vault.Inspect(archive)
	if err != nil {
		return incomingSelection{}, fmt.Errorf("impossible d’ouvrir le coffre %q : %w", filepath.Base(archive), err)
	}
	if expectsParano != (mode == vault.ModeParano) {
		return incomingSelection{}, fmt.Errorf("l’extension de %q ne correspond pas à l’en-tête du coffre", filepath.Base(archive))
	}
	return incomingSelection{archive: archive, mode: mode}, nil
}
