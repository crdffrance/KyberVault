package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/test"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestValidOutputName(t *testing.T) {
	tests := []struct {
		input, suffix, want string
	}{
		{input: "Coffre", suffix: ".tar.age", want: "Coffre.tar.age"},
		{input: "Coffre.TAR.AGE.PGP", suffix: ".tar.age.pgp", want: "Coffre.tar.age.pgp"},
		{input: "Dossier restauré", want: "Dossier restauré"},
		{input: ".tar.age", suffix: ".tar.age"},
		{input: "../secret", suffix: ".tar.age"},
		{input: "annexes\\coffre", suffix: ".tar.age"},
		{input: "nom."},
	}
	for _, tt := range tests {
		got, err := validOutputName(tt.input, tt.suffix)
		if got != tt.want || (err != nil) != (tt.want == "") {
			t.Errorf("validOutputName(%q, %q) = %q, %v; want %q", tt.input, tt.suffix, got, err, tt.want)
		}
	}
}

func TestRestoreParanoAllowsExistingCredentialCombinations(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"))
	r := d.restore
	r.mode = vault.ModeParano
	r.archive = "coffre.tar.age.pgp"
	r.key = "sauvegarde.key.age"
	r.output.directory = t.TempDir()
	r.passphrase.SetText("phrase choisie ailleurs")
	r.keyPassphrase.SetText(r.passphrase.Text)
	if r.submit.Disabled() {
		t.Fatal("the form rejected the existing Parano credentials before attempting decryption")
	}
}

func TestWritePublicKeyNeverReplacesDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public.txt")
	if err := writePublicKey(path, "public key"); err != nil {
		t.Fatal(err)
	}
	if err := writePublicKey(path, "replacement"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second export = %v; want existing destination error", err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "public key\n" {
		t.Fatalf("public key content = %q", payload)
	}
}

func TestMixedDropAndPassphraseConfirmation(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"))
	location := t.TempDir()
	folder := filepath.Join(location, "un dossier")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(location, "un fichier")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(folder, "enfant")
	if err := os.WriteFile(child, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(file), storage.NewFileURI(folder), storage.NewFileURI(child)})
	want := []string{file, folder}
	for i, path := range want {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		want[i] = resolved
	}
	if !slices.Equal(d.encrypt.sources, want) {
		t.Fatalf("sources = %v; want %v", d.encrypt.sources, want)
	}

	e := d.encrypt
	e.output.directory = t.TempDir()
	e.refresh()
	if !e.submit.Disabled() {
		t.Fatal("enabled before the generated phrase was recorded")
	}
	e.saved.SetChecked(true)
	if e.submit.Disabled() {
		t.Fatal("disabled with valid inputs")
	}
	e.phrase.SetText("une phrase de remplacement")
	if !e.submit.Disabled() || e.saved.Checked {
		t.Fatal("editing the phrase did not require a new confirmation")
	}
	e.confirmation.SetText(e.phrase.Text)
	e.saved.SetChecked(true)
	if e.submit.Disabled() {
		t.Fatal("disabled after confirming the replacement phrase")
	}
	e.modePicker.SetSelected(paranoLabel)
	if !e.submit.Disabled() || e.output.suffix.Text != ".tar.age.pgp" {
		t.Fatal("Parano must require a recipient and use an explicit suffix")
	}
}
