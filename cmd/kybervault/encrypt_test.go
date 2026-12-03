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
	if e.mode != vault.ModePassphrase || e.keyControls.Visible() || e.parano.Checked ||
		e.submit.Disabled() || e.output.suffix.Text != ".tar.age" {
		t.Fatal("passphrase encryption should be available without any public key or Parano controls")
	}

	e.submitEncrypt()
	top := d.window.Canvas().Overlays().Top()
	if top == nil {
		t.Fatal("submitting passphrase mode did not prompt for credentials")
	}
	var entries []*widget.Entry
	var submit, closeButton *widget.Button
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
		}
	})
	if len(entries) != 2 || submit == nil || closeButton == nil {
		t.Fatal("passphrase dialog did not contain both entries and actions")
	}
	phrase, confirm := entries[0], entries[1]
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
	if submit.Disabled() {
		t.Fatal("a matching nonblank passphrase should be accepted")
	}
	test.Tap(closeButton)
	if phrase.Text != "" || confirm.Text != "" || d.job != nil {
		t.Fatal("closing the passphrase dialog should clear it without starting encryption")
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
