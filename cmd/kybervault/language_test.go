package main

import (
	"path/filepath"
	"testing"

	"filippo.io/age"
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

func TestChangingLanguageKeepsRecoveryRecipientAndPadding(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	app.Preferences().SetString(languagePreference, "fr")
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	source := writeSelectionFile(t, filepath.Join(t.TempDir(), "document.txt"), nil)
	d.acceptSelection([]string{source})

	primary, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.encrypt.setRecipient(primary.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	if err := d.encrypt.setRecoveryRecipient(recovery.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	d.encrypt.padding.SetChecked(true)

	for _, language := range []uiLanguage{english, french} {
		d.changeLanguage(language)
		if got := d.encrypt.recipient; got != primary.Recipient().String() {
			t.Fatalf("primary recipient after %s = %q", language, got)
		}
		if got := d.encrypt.recoveryRecipient; got != recovery.Recipient().String() {
			t.Fatalf("recovery recipient after %s = %q", language, got)
		}
		if !d.encrypt.padding.Checked {
			t.Fatalf("padding was disabled after changing language to %s", language)
		}
		if d.encrypt.submit.Disabled() {
			t.Fatalf("encryption became unavailable after changing language to %s", language)
		}
	}
}

func TestChangingLanguageKeepsPassphraseCascade(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	source := writeSelectionFile(t, filepath.Join(t.TempDir(), "document.txt"), nil)
	d.acceptSelection([]string{source})
	d.encrypt.setProtectionMode(vault.ModePassphrase)
	d.encrypt.ultra.SetChecked(true)
	d.changeLanguage(english)
	if d.encrypt.mode != vault.ModeUltraParano || !d.encrypt.passphraseOnly ||
		d.encrypt.protection.Selected != "Passphrase" || !d.encrypt.ultra.Checked || d.encrypt.keyControls.Visible() {
		t.Fatal("language change lost passphrase Ultra Parano selection")
	}
}
