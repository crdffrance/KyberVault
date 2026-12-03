package main

import (
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2/test"
	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestPreferredLanguage(t *testing.T) {
	for _, tt := range []struct {
		preference, host string
		want             uiLanguage
	}{
		{preference: "", host: "fr", want: french},
		{preference: "", host: "en", want: english},
		{preference: "", host: "de", want: english},
		{preference: "fr", host: "en", want: french},
		{preference: "en", host: "fr", want: english},
	} {
		if got := preferredLanguage(tt.preference, tt.host); got != tt.want {
			t.Errorf("preferredLanguage(%q, %q) = %q; want %q", tt.preference, tt.host, got, tt.want)
		}
	}
}

func TestChangingLanguageKeepsSelectionAndTranslatesRestore(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	app.Preferences().SetString(languagePreference, "fr")
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	dir := t.TempDir()
	source := writeSelectionFile(t, filepath.Join(dir, "document.txt"), nil)
	d.acceptSelection([]string{source})
	d.encrypt.setProtectionMode(vault.ModePassphrase)
	destination := filepath.Join(dir, "design.tar.age")
	d.encrypt.setOutputPath(destination)

	d.changeLanguage(english)
	if got := app.Preferences().String(languagePreference); got != "en" {
		t.Fatalf("saved language = %q; want en", got)
	}
	if d.encrypt.submit.Text != "Encrypt" || d.encrypt.protection.Selected != "Passphrase" || d.encrypt.keyControls.Visible() || d.encrypt.submit.Disabled() {
		t.Fatal("switching to English should keep the active symmetric encryption selection")
	}
	if got, err := d.encrypt.output.finalPath(); err != nil || got != destination {
		t.Fatalf("destination = %q, %v; want %q", got, err, destination)
	}
	if got := d.errorText(l10n.NewError("Erreur", "Error")); got != "Error" {
		t.Fatalf("diagnostic = %q; want Error", got)
	}

	d.clearSelection()
	d.restore.useArchive(filepath.Join(dir, "design.tar.age"), vault.ModePassphrase)
	d.restore.passphrase.SetText("a secret phrase")
	d.changeLanguage(french)
	if d.restore.submit.Text != "Déchiffrer" || d.restore.output.name.Text != "design restauré" || d.restore.mode != vault.ModePassphrase {
		t.Fatal("switching to French should translate the active restore form and suggested name")
	}
	if d.restore.passphrase.Text != "" || !d.restore.submit.Disabled() {
		t.Fatal("switching languages should clear the restore secret")
	}
}
