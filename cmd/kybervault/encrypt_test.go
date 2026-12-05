package main

import (
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestPassphraseEncryptionRequiresAnExactNonblankConfirmation(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	file := writeSelectionFile(t, filepath.Join(t.TempDir(), "document.txt"), nil)
	d.acceptSelection([]string{file})
	e := d.encrypt

	e.setProtectionMode(vault.ModeParano)
	e.setProtectionMode(vault.ModePassphrase)
	if e.mode != vault.ModePassphrase || e.keyControls.Visible() || !e.modeControls.Visible() || e.parano.Checked || e.ultra.Checked ||
		e.submit.Disabled() || e.output.suffix.Text != ".tar.age" {
		t.Fatal("passphrase encryption should remain available with cascade controls and without a public key")
	}

	e.submitEncrypt()
	top := d.window.Canvas().Overlays().Top()
	if top == nil {
		t.Fatal("submitting passphrase mode did not prompt for credentials")
	}
	var entries []*widget.Entry
	var submit, closeButton *widget.Button
	var saved *widget.Check
	walkDialog(top, func(obj fyne.CanvasObject) {
		switch obj := obj.(type) {
		case *widget.Entry:
			entries = append(entries, obj)
		case *widget.Button:
			switch obj.Text {
			case d.t("Chiffrer", "Encrypt"):
				submit = obj
			case d.t("Fermer", "Close"):
				closeButton = obj
			}
		case *widget.Check:
			if obj.Text == d.t("J’ai sauvegardé cette phrase", "I have saved this passphrase") {
				saved = obj
			}
		}
	})
	if len(entries) != 2 || submit == nil || closeButton == nil || saved == nil {
		t.Fatal("passphrase dialog did not contain both entries and actions")
	}
	phrase, confirm := entries[0], entries[1]
	if phrase.Text == "" || confirm.Text != phrase.Text {
		t.Fatal("passphrase mode should start with a generated matching phrase")
	}
	phrase.SetText("   ")
	confirm.SetText("   ")
	if !submit.Disabled() {
		t.Fatal("whitespace-only passphrases must not be accepted")
	}
	phrase.SetText(" phrase personnelle ")
	confirm.SetText("phrase personnelle")
	if !submit.Disabled() {
		t.Fatal("confirmation must match the original text, including spaces")
	}
	confirm.SetText(phrase.Text)
	if !submit.Disabled() {
		t.Fatal("encryption must wait for the user to confirm the passphrase is saved")
	}
	saved.SetChecked(true)
	if submit.Disabled() {
		t.Fatal("a saved matching nonblank passphrase should be accepted")
	}
	phrase.SetText("a different phrase")
	if saved.Checked || !submit.Disabled() {
		t.Fatal("changing the phrase must require a new confirmation and saved acknowledgement")
	}
	test.Tap(closeButton)
	if phrase.Text != "" || confirm.Text != "" || d.job != nil {
		t.Fatal("closing the passphrase dialog should clear it without starting encryption")
	}
}

func TestPassphraseCanSelectEitherCascade(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	file := writeSelectionFile(t, filepath.Join(t.TempDir(), "document.txt"), nil)
	d.acceptSelection([]string{file})
	e := d.encrypt
	e.protection.SetSelected(d.t("Phrase secrète", "Passphrase"))
	if e.mode != vault.ModePassphrase || !e.passphraseOnly || e.parano.Disabled() || e.ultra.Disabled() {
		t.Fatal("passphrase selection must leave both cascade options available")
	}
	e.parano.SetChecked(true)
	if e.mode != vault.ModeParano || !e.passphraseOnly || !e.parano.Checked || e.keyControls.Visible() ||
		e.output.suffix.Text != ".tar.age.pgp" || e.submit.Disabled() {
		t.Fatal("passphrase Parano should need no public key and use the Parano suffix")
	}
	e.ultra.SetChecked(true)
	if e.mode != vault.ModeUltraParano || !e.passphraseOnly || e.parano.Checked || !e.ultra.Checked ||
		e.output.suffix.Text != ".tar.age.pgp.ascon" || e.submit.Disabled() {
		t.Fatal("passphrase Ultra Parano should remain exclusive and need no public key")
	}
	e.protection.SetSelected(d.t("Clé post-quantique", "Post-quantum key"))
	if e.mode != vault.ModeUltraParano || e.passphraseOnly || !e.submit.Disabled() {
		t.Fatal("changing the credential type should preserve Ultra Parano and require a public key")
	}
	e.protection.SetSelected(d.t("Phrase secrète", "Passphrase"))
	e.ultra.SetChecked(false)
	if e.mode != vault.ModePassphrase || e.output.suffix.Text != ".tar.age" {
		t.Fatal("unchecking Ultra Parano should return to ordinary passphrase encryption")
	}
}

func TestCanceledParanoDialogDiscardsGeneratedPhrase(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	d.encrypt.confirmParano(vault.EncryptRequest{Mode: vault.ModeParano})
	if d.encrypt.paranoPhrase == "" {
		t.Fatal("Parano dialog did not generate a phrase")
	}
	var closeButton *widget.Button
	walkDialog(d.window.Canvas().Overlays().Top(), func(obj fyne.CanvasObject) {
		if button, ok := obj.(*widget.Button); ok && button.Text == d.t("Fermer", "Close") {
			closeButton = button
		}
	})
	if closeButton == nil {
		t.Fatal("Parano dialog has no close button")
	}
	test.Tap(closeButton)
	if d.encrypt.paranoPhrase != "" {
		t.Fatal("closing Parano dialog retained its generated phrase")
	}
}

func TestArchiveOptionsUpdateDestinationAndCredentialControls(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	file := writeSelectionFile(t, filepath.Join(t.TempDir(), "document.txt"), nil)
	d.acceptSelection([]string{file})
	e := d.encrypt
	e.setProtectionMode(vault.ModePassphrase)
	if !e.keyFileBox.Visible() {
		t.Fatal("passphrase mode should offer the optional keyfile")
	}
	e.split.SetSelected("1 GiB")
	e.recovery.SetChecked(true)
	e.compression.SetChecked(true)
	if e.splitSize() != 1<<30 || !e.recovery.Checked || !e.compression.Checked || e.output.suffix.Text != ".tar.age.kvparts" {
		t.Fatal("split, recovery and compression controls were not applied")
	}
	e.split.SetSelected(d.t("Un seul fichier", "One file"))
	if e.recovery.Checked || e.output.suffix.Text != ".tar.age" {
		t.Fatal("turning off parts must turn off recovery")
	}
	e.setProtectionMode(vault.ModeHybrid)
	if e.keyFileBox.Visible() {
		t.Fatal("public-key protection should not offer a passphrase keyfile")
	}
}

func walkDialog(obj fyne.CanvasObject, visit func(fyne.CanvasObject)) {
	visit(obj)
	switch obj := obj.(type) {
	case *widget.Entry, *widget.Button:
		return
	case *fyne.Container:
		for _, child := range obj.Objects {
			walkDialog(child, visit)
		}
	case fyne.Widget:
		for _, child := range test.WidgetRenderer(obj).Objects() {
			walkDialog(child, visit)
		}
	}
}
