package main

import (
	"context"
	"errors"
	"path/filepath"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func (d *desktop) showSigningKeyDialog() {
	if d.job != nil {
		return
	}
	phrase := widget.NewPasswordEntry()
	confirm := widget.NewPasswordEntry()
	saved := widget.NewCheck(d.t("J’ai sauvegardé la phrase de la clé de signature", "I saved the signing key passphrase"), nil)
	create := widget.NewButton(d.t("Créer la clé", "Create key"), nil)
	create.Importance = widget.HighImportance
	var output *outputPicker
	refresh := func() {
		_, err := output.finalPath()
		setEnabled(err == nil && phrase.Text != "" && phrase.Text == confirm.Text && saved.Checked, create)
	}
	output = newOutputPicker(d, d.t("Nom de la sauvegarde", "Backup name"), d.t("Signature-KyberVault", "KyberVault-signing-key"), refresh)
	output.suffix.SetText(".sign.key.age")
	phrase.OnChanged = func(string) { saved.SetChecked(false); refresh() }
	confirm.OnChanged = func(string) { refresh() }
	saved.OnChanged = func(bool) { refresh() }
	generate := widget.NewButton(d.t("Nouvelle phrase générée", "New generated passphrase"), func() {
		value, err := vault.GeneratePassphrase()
		if err != nil {
			d.showError(err)
			return
		}
		phrase.SetText(value)
		confirm.SetText(value)
	})
	copyPhrase := widget.NewButton(d.t("Copier", "Copy"), func() { d.copy(phrase.Text) })
	box := container.NewVBox(
		wrappingLabel(d.t("Cette clé signe les coffres partagés. Conservez sa sauvegarde privée et sa phrase séparément.",
			"This key signs shared vaults. Keep its private backup and passphrase separately.")),
		field(d.t("Phrase de la sauvegarde", "Backup passphrase"), container.NewBorder(nil, nil, nil, copyPhrase, phrase)),
		field(d.t("Confirmer la phrase", "Confirm passphrase"), confirm),
		container.NewHBox(generate, saved),
		wrappingLabel(d.t("Une phrase copiée peut rester dans l’historique du presse-papiers.", "A copied passphrase may remain in clipboard history.")),
		output.content,
		container.NewHBox(create),
	)
	popup := dialog.NewCustom(d.t("Créer une clé de signature", "Create a signing key"), d.t("Fermer", "Close"), box, d.window)
	popup.SetOnClosed(func() { phrase.SetText(""); confirm.SetText("") })
	create.OnTapped = func() {
		path, err := output.finalPath()
		if err != nil {
			d.showError(err)
			return
		}
		secret := phrase.Text
		popup.Hide()
		var public string
		d.start(d.t("Création de la clé de signature…", "Creating the signing key…"),
			func(ctx context.Context, _ func(vault.Progress)) error {
				var err error
				public, err = vault.GenerateSigningKey(ctx, path, secret)
				return err
			},
			func() { d.showSigningPublicKey(public) },
			d.t("La sauvegarde de la clé de signature a été créée.", "The signing key backup is ready."), filepath.Dir(path),
			func() { secret = "" })
	}
	refresh()
	popup.Resize(fyne.NewSize(570, 405))
	popup.Show()
	generate.OnTapped()
}

func (d *desktop) showSigningPublicKey(public string) {
	fingerprint, _ := vault.SigningPublicFingerprint(public)
	key := widget.NewEntry()
	key.SetText(public)
	key.Disable()
	copyKey := widget.NewButton(d.t("Copier la clé publique", "Copy public key"), func() { d.copy(public) })
	exportKey := widget.NewButton(d.t("Exporter", "Export"), nil)
	box := container.NewVBox(
		wrappingLabel(d.t("Transmettez cette clé publique aux personnes qui doivent vérifier vos coffres signés. Elles doivent confirmer son empreinte par un canal fiable.",
			"Share this public key with people who verify your signed vaults. They must confirm its fingerprint through a trusted channel.")),
		key,
		wrappingLabel(d.t("Empreinte du signataire · ", "Signer fingerprint · ")+fingerprint),
		container.NewHBox(copyKey, exportKey),
	)
	popup := dialog.NewCustom(d.t("Clé publique de signature", "Signing public key"), d.t("Fermer", "Close"), box, d.window)
	exportKey.OnTapped = func() { popup.Hide(); d.exportPublicKey(public) }
	popup.Resize(fyne.NewSize(560, 270))
	popup.Show()
}

func (d *desktop) chooseVaultToSign() {
	if d.job != nil {
		return
	}
	selected := func(archive string) {
		if _, err := vault.Inspect(archive); err != nil {
			d.showError(err)
			return
		}
		d.pickFile(d.t("Choisir la sauvegarde de la clé de signature", "Choose the signing key backup"), func(keyFile string) {
			d.showSignArchiveDialog(archive, keyFile)
		})
	}
	var popup dialog.Dialog
	file := widget.NewButton(d.t("Choisir un fichier coffre", "Choose a vault file"), func() {
		popup.Hide()
		d.pickFile(d.t("Choisir le coffre à signer", "Choose the vault to sign"), selected)
	})
	parts := widget.NewButton(d.t("Choisir un dossier .kvparts", "Choose a .kvparts folder"), func() {
		popup.Hide()
		d.pickFolder(d.t("Choisir le coffre fractionné à signer", "Choose the split vault to sign"), func(path string) {
			if !vault.IsParts(path) {
				d.showError(errors.New(d.t("Choisissez un dossier .kvparts.", "Choose a .kvparts directory.")))
				return
			}
			selected(path)
		})
	})
	popup = dialog.NewCustom(d.t("Signer un coffre", "Sign a vault"), d.t("Fermer", "Close"), container.NewVBox(
		wrappingLabel(d.t("Sélectionnez un fichier coffre ou un dossier de parties.", "Choose a vault file or a parts directory.")),
		container.NewHBox(file, parts),
	), d.window)
	popup.Resize(fyne.NewSize(520, 200))
	popup.Show()
}

func (d *desktop) showSignArchiveDialog(archive, keyFile string) {
	phrase := widget.NewPasswordEntry()
	sign := widget.NewButton(d.t("Signer", "Sign"), nil)
	sign.Importance = widget.HighImportance
	sign.Disable()
	phrase.OnChanged = func(value string) { setEnabled(value != "", sign) }
	box := container.NewVBox(
		wrappingLabel(filepath.Base(archive)),
		wrappingLabel(d.t("La signature sera enregistrée à côté du coffre dans un fichier .sig. Transmettez le coffre et sa signature ensemble.",
			"The signature will be saved beside the vault as a .sig file. Share the vault and signature together.")),
		field(d.t("Phrase de la clé de signature", "Signing key passphrase"), phrase),
		container.NewHBox(sign),
	)
	popup := dialog.NewCustom(d.t("Signer le coffre", "Sign the vault"), d.t("Fermer", "Close"), box, d.window)
	popup.SetOnClosed(func() { phrase.SetText("") })
	sign.OnTapped = func() {
		secret := phrase.Text
		popup.Hide()
		d.start(d.t("Signature du coffre…", "Signing the vault…"),
			func(ctx context.Context, _ func(vault.Progress)) error {
				return vault.SignArchive(ctx, archive, keyFile, secret)
			},
			nil,
			d.t("Signature créée. Partagez le coffre et son fichier .sig ensemble.", "Signature created. Share the vault and its .sig file together."),
			filepath.Dir(archive),
			func() { secret = "" })
	}
	popup.Resize(fyne.NewSize(550, 265))
	popup.Show()
	d.window.Canvas().Focus(phrase)
}
