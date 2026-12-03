package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func (d *desktop) showKeyDialog() {
	if d.job != nil {
		return
	}
	phrase := widget.NewPasswordEntry()
	confirm := widget.NewPasswordEntry()
	saved := widget.NewCheck("J’ai sauvegardé la phrase de la clé", nil)
	submit := widget.NewButton("Créer la clé", nil)
	submit.Importance = widget.HighImportance
	var output *outputPicker
	refresh := func() {
		_, err := output.finalPath()
		value := phrase.Text
		setEnabled(err == nil && value != "" && value == confirm.Text && saved.Checked, submit)
	}
	output = newOutputPicker(d, "Nom de la sauvegarde", "Cle-KyberVault", refresh)
	output.suffix.SetText(".key.age")
	phrase.OnChanged = func(string) {
		saved.SetChecked(false)
		refresh()
	}
	confirm.OnChanged = func(string) { refresh() }
	saved.OnChanged = func(bool) { refresh() }
	generate := widget.NewButton("Générer une phrase", func() {
		generated, err := vault.GeneratePassphrase()
		if err != nil {
			d.showError(err)
			return
		}
		phrase.SetText(generated)
		confirm.SetText(generated)
	})
	copyPhrase := widget.NewButton("Copier", func() { d.copy(phrase.Text) })
	box := container.NewVBox(
		wrappingLabel("La sauvegarde contient votre clé privée. Protégez-la avec une phrase distincte de celles de vos coffres."),
		field("Phrase de la sauvegarde", container.NewBorder(nil, nil, nil, copyPhrase, phrase)),
		field("Confirmer la phrase", confirm),
		container.NewHBox(generate, saved),
		wrappingLabel("La phrase copiée peut rester dans l’historique du presse-papiers."),
		output.content,
		container.NewHBox(submit),
	)
	popup := dialog.NewCustom("Créer une clé post-quantique", "Fermer", box, d.window)
	popup.SetOnClosed(func() {
		phrase.SetText("")
		confirm.SetText("")
	})
	submit.OnTapped = func() {
		path, err := output.finalPath()
		if err != nil {
			d.showError(err)
			return
		}
		passphrase := phrase.Text
		popup.Hide()
		d.createIdentity(path, passphrase)
	}
	refresh()
	popup.Resize(fyne.NewSize(570, 405))
	popup.Show()
}

func (d *desktop) createIdentity(path, passphrase string) {
	var publicKey string
	d.start(
		"Création de la clé post-quantique…",
		func(ctx context.Context, _ func(vault.Progress)) error {
			var err error
			publicKey, err = vault.GenerateIdentity(ctx, path, passphrase)
			return err
		},
		func() { d.showPublicKey(publicKey) },
		"La sauvegarde chiffrée de la clé privée a été créée.",
		filepath.Dir(path),
	)
}

func (d *desktop) showPublicKey(publicKey string) {
	fingerprint, _ := vault.RecipientFingerprint(publicKey)
	key := widget.NewEntry()
	key.SetText(publicKey)
	key.Disable()
	copyKey := widget.NewButton("Copier la clé publique", func() { d.copy(publicKey) })
	exportKey := widget.NewButton("Exporter", nil)
	useKey := widget.NewButton("Utiliser cette clé", nil)
	useKey.Importance = widget.HighImportance
	content := container.NewVBox(
		wrappingLabel("Partagez la clé publique avec les personnes qui doivent chiffrer un coffre pour vous."),
		key,
		wrappingLabel("Empreinte de la clé : "+fingerprint),
		container.NewHBox(copyKey, exportKey, useKey),
	)
	popup := dialog.NewCustom("Clé publique post-quantique", "Fermer", content, d.window)
	exportKey.OnTapped = func() {
		popup.Hide()
		d.exportPublicKey(publicKey)
	}
	useKey.OnTapped = func() {
		if d.encrypt.mode == vault.ModePassphrase {
			d.encrypt.modePicker.SetSelected(hybridLabel)
		}
		d.encrypt.recipient.SetText(publicKey)
		d.tabs.SelectIndex(0)
		popup.Hide()
	}
	popup.Resize(fyne.NewSize(540, 215))
	popup.Show()
}

func (d *desktop) exportPublicKey(publicKey string) {
	submit := widget.NewButton("Exporter", nil)
	submit.Importance = widget.HighImportance
	var output *outputPicker
	refresh := func() {
		_, err := output.finalPath()
		setEnabled(err == nil, submit)
	}
	output = newOutputPicker(d, "Nom de la clé publique", "Cle-publique-KyberVault", refresh)
	output.suffix.SetText(".txt")
	box := container.NewVBox(output.content, container.NewHBox(submit))
	popup := dialog.NewCustom("Exporter la clé publique", "Fermer", box, d.window)
	submit.OnTapped = func() {
		path, err := output.finalPath()
		if err != nil {
			d.showError(err)
			return
		}
		if err := writePublicKey(path, publicKey); err != nil {
			d.showError(err)
			return
		}
		popup.Hide()
		dialog.ShowInformation("Clé publique exportée", path, d.window)
	}
	refresh()
	popup.Resize(fyne.NewSize(525, 240))
	popup.Show()
}

func writePublicKey(path, key string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, writeErr := file.WriteString(key + "\n")
	err = errors.Join(writeErr, file.Close())
	if err != nil {
		err = errors.Join(err, os.Remove(path))
	}
	return err
}
