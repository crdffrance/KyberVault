package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func writeSelectionFile(t *testing.T, path string, contents []byte) string {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResolveSelectionRecognizesArchiveModes(t *testing.T) {
	root := t.TempDir()
	source := writeSelectionFile(t, filepath.Join(root, "document.txt"), []byte("contenu"))
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		mode vault.Mode
		key  bool
	}{
		{"ancien.AGE", vault.ModePassphrase, false},
		{"coffre.TAR.AGE", vault.ModeHybrid, true},
		{"renomme.age", vault.ModeHybrid, true},
		{"sans-extension", vault.ModeHybrid, true},
		{"double.TaR.Age.PgP", vault.ModeParano, true},
		{"phrase.TaR.Age.PgP", vault.ModeParano, false},
		{"ultra.TaR.Age.PgP.AsCoN", vault.ModeUltraParano, true},
		{"phrase-ultra.TaR.Age.PgP.AsCoN", vault.ModeUltraParano, false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			archive := filepath.Join(root, tt.name)
			req := vault.EncryptRequest{
				Sources:     []string{source},
				Destination: archive,
				Mode:        tt.mode,
				Passphrase:  "phrase de test",
			}
			if tt.key {
				req.Recipient = identity.Recipient().String()
			}
			if err := vault.Encrypt(t.Context(), req, nil); err != nil {
				t.Fatal(err)
			}
			selection, err := resolveSelection([]string{archive})
			if err != nil {
				t.Fatal(err)
			}
			if selection.archive != archive || selection.mode != tt.mode || len(selection.sources) != 0 {
				t.Fatalf("selection = %+v, want %q in mode %s", selection, archive, tt.mode)
			}

			data, err := os.ReadFile(archive)
			if err != nil {
				t.Fatal(err)
			}
			suffix := ".tar.age.pgp"
			if tt.mode == vault.ModeParano || tt.mode == vault.ModeUltraParano {
				suffix = ".age"
			}
			wrongExtension := writeSelectionFile(t, filepath.Join(t.TempDir(), "mal-renomme"+suffix), data)
			if _, err := resolveSelection([]string{wrongExtension}); err == nil || !strings.Contains(err.Error(), "l’extension") {
				t.Fatalf("resolveSelection with a mismatched extension = %v", err)
			}
		})
	}
}

func TestResolveSelectionRecognizesSplitVaultDirectory(t *testing.T) {
	root := t.TempDir()
	source := writeSelectionFile(t, filepath.Join(root, "document.txt"), []byte("contents"))
	archive := filepath.Join(root, "document.tar.age.kvparts")
	if err := vault.Encrypt(t.Context(), vault.EncryptRequest{
		Sources: []string{source}, Destination: archive, Mode: vault.ModePassphrase,
		Passphrase: "split selection phrase", SplitSize: 1 << 20,
	}, nil); err != nil {
		t.Fatal(err)
	}
	selection, err := resolveSelection([]string{archive})
	if err != nil || selection.archive != archive || selection.mode != vault.ModePassphrase {
		t.Fatalf("split selection = %+v, %v", selection, err)
	}
}

func TestResolveSelectionClassifiesArchiveNamedDirectoryAsSource(t *testing.T) {
	root := t.TempDir()
	folder := filepath.Join(root, "dossier.tar.age.pgp")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	child := writeSelectionFile(t, filepath.Join(folder, "dedans.txt"), nil)
	file := writeSelectionFile(t, filepath.Join(root, "a-chiffrer.txt"), nil)
	selection, err := resolveSelection([]string{folder, child, file, file})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{folder, file}
	for i, path := range want {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		want[i] = resolved
	}
	if !slices.Equal(selection.sources, want) || selection.archive != "" || selection.mode != "" {
		t.Fatalf("selection = %+v, want sources %v", selection, want)
	}
}

func TestResolveSelectionRejectsInvalidDrops(t *testing.T) {
	root := t.TempDir()
	file := writeSelectionFile(t, filepath.Join(root, "document.txt"), nil)
	bad := writeSelectionFile(t, filepath.Join(root, "corrompu.tar.age"), []byte("coffre sans en-tête"))
	other := writeSelectionFile(t, filepath.Join(root, "second.age"), nil)
	backup := writeSelectionFile(t, filepath.Join(root, "sauvegarde.KEY.AGE"), nil)
	cases := []struct {
		name  string
		paths []string
		want  string
	}{
		{"mixed files", []string{file, bad}, "séparément"},
		{"multiple archives", []string{bad, other}, "un seul coffre"},
		{"invalid header", []string{bad}, "impossible d’ouvrir le coffre"},
		{"key backup", []string{backup}, "sauvegarde de clé"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			selection, err := resolveSelection(tt.paths)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("resolveSelection = %+v, %v; want error containing %q", selection, err, tt.want)
			}
			if len(selection.sources) != 0 || selection.archive != "" || selection.mode != "" {
				t.Fatalf("invalid drop unexpectedly selected %+v", selection)
			}
		})
	}
}

func TestResolveSelectionRejectsArchiveNamedSymlink(t *testing.T) {
	root := t.TempDir()
	file := writeSelectionFile(t, filepath.Join(root, "document.txt"), nil)
	symbolic := filepath.Join(root, "coffre.tar.age")
	if err := os.Symlink(file, symbolic); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := resolveSelection([]string{symbolic}); err == nil {
		t.Fatal("an archive-named symlink was accepted")
	}
}
