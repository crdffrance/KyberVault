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
	d.showKeyDialogWithPurpose(false)
}

func (d *desktop) showKeyFileDialog() {
	if d.job != nil {
		return
	}
	submit := widget.NewButton(d.t("Créer le fichier-clé", "Create keyfile"), nil)
	submit.Importance = widget.HighImportance
	var output *outputPicker
	refresh := func() {
		_, err := output.finalPath()
		setEnabled(err == nil, submit)
	}
	output = newOutputPicker(d, d.t("Nom du fichier-clé", "Keyfile name"), d.t("Fichier-cle-KyberVault", "KyberVault-keyfile"), refresh)
	output.suffix.SetText(".kvkey")
	box := container.NewVBox(
		wrappingLabel(d.t("Gardez ce fichier séparément du coffre. La phrase et ce fichier seront tous deux nécessaires pour l’ouvrir.",
			"Keep this file separate from the vault. Both the passphrase and this file will be needed to open it.")),
		output.content,
		container.NewHBox(submit),
	)
	popup := dialog.NewCustom(d.t("Créer un fichier-clé", "Create a keyfile"), d.t("Fermer", "Close"), box, d.window)
	submit.OnTapped = func() {
		path, err := output.finalPath()
		if err != nil {
			d.showError(err)
			return
		}
		popup.Hide()
		d.start(
			d.t("Création du fichier-clé…", "Creating keyfile…"),
			func(ctx context.Context, _ func(vault.Progress)) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return vault.GenerateKeyFile(ctx, path)
			},
			func() { d.encrypt.keyFile = path; d.encrypt.refresh() },
			d.t("Fichier-clé créé. Conservez une copie séparée.", "Keyfile created. Keep a separate backup."),
			filepath.Dir(path),
			nil,
		)
	}
	refresh()
	popup.Resize(fyne.NewSize(540, 255))
	popup.Show()
}

func (d *desktop) showRecoveryKeyDialog() {
	d.showKeyDialogWithPurpose(true)
}

func (d *desktop) showKeyDialogWithPurpose(recovery bool) {
	if d.job != nil {
		return
	}
	phrase := widget.NewPasswordEntry()
	confirm := widget.NewPasswordEntry()
	saved := widget.NewCheck(d.t("J’ai sauvegardé la phrase de la clé", "I saved the key passphrase"), nil)
	submit := widget.NewButton(d.t("Créer la clé", "Create key"), nil)
	submit.Importance = widget.HighImportance
	var output *outputPicker
	refresh := func() {
		_, err := output.finalPath()
		value := phrase.Text
		setEnabled(err == nil && value != "" && value == confirm.Text && saved.Checked, submit)
	}
	defaultName := d.t("Cle-KyberVault", "KyberVault-key")
	if recovery {
		defaultName = d.t("Cle-secours-KyberVault", "KyberVault-recovery-key")
	}
	output = newOutputPicker(d, d.t("Nom de la sauvegarde", "Backup name"), defaultName, refresh)
	output.suffix.SetText(".key.age")
	phrase.OnChanged = func(string) {
		saved.SetChecked(false)
		refresh()
	}
	confirm.OnChanged = func(string) { refresh() }
	saved.OnChanged = func(bool) { refresh() }
	generate := widget.NewButton(d.t("Générer une phrase", "Generate passphrase"), func() {
		generated, err := vault.GeneratePassphrase()
		if err != nil {
			d.showError(err)
			return
		}
		phrase.SetText(generated)
		confirm.SetText(generated)
	})
	copyPhrase := widget.NewButton(d.t("Copier", "Copy"), func() { d.copy(phrase.Text) })
	box := container.NewVBox(
		wrappingLabel(d.t("La sauvegarde contient votre clé privée. Protégez-la avec une phrase distincte de celles de vos coffres.", "The backup contains your private key. Protect it with a different passphrase from the ones you use for vaults.")),
		field(d.t("Phrase de la sauvegarde", "Backup passphrase"), container.NewBorder(nil, nil, nil, copyPhrase, phrase)),
		field(d.t("Confirmer la phrase", "Confirm passphrase"), confirm),
		container.NewHBox(generate, saved),
		wrappingLabel(d.t("La phrase copiée peut rester dans l’historique du presse-papiers.", "A copied passphrase may remain in your clipboard history.")),
		output.content,
		container.NewHBox(submit),
	)
	popup := dialog.NewCustom(d.t("Créer une clé post-quantique", "Create a post-quantum key"), d.t("Fermer", "Close"), box, d.window)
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
		d.createIdentity(path, passphrase, recovery)
	}
	refresh()
	popup.Resize(fyne.NewSize(570, 405))
	popup.Show()
	generate.OnTapped()
}

func (d *desktop) createIdentity(path, passphrase string, recovery bool) {
	var publicKey string
	d.start(
		d.t("Création de la clé post-quantique…", "Creating the post-quantum key…"),
		func(ctx context.Context, _ func(vault.Progress)) error {
			var err error
			publicKey, err = vault.GenerateIdentity(ctx, path, passphrase)
			return err
		},
		func() { d.showPublicKey(publicKey, recovery) },
		d.t("La sauvegarde chiffrée de la clé privée a été créée.", "The encrypted private key backup is ready."),
		filepath.Dir(path),
		func() { passphrase = "" },
	)
}

func (d *desktop) showPublicKey(publicKey string, recovery bool) {
	fingerprint, _ := vault.RecipientFingerprint(publicKey)
	key := widget.NewEntry()
	key.SetText(publicKey)
	key.Disable()
	copyKey := widget.NewButton(d.t("Copier la clé publique", "Copy public key"), func() { d.copy(publicKey) })
	exportKey := widget.NewButton(d.t("Exporter", "Export"), nil)
	useLabel := d.t("Utiliser cette clé", "Use this key")
	if recovery {
		useLabel = d.t("Utiliser comme clé de secours", "Use as recovery key")
	}
	useKey := widget.NewButton(useLabel, nil)
	useKey.Importance = widget.HighImportance
	content := container.NewVBox(
		wrappingLabel(d.t("Partagez la clé publique avec les personnes qui doivent chiffrer un coffre pour vous.", "Share the public key with anyone who needs to encrypt a vault for you.")),
		wrappingLabel(d.t("Conservez la sauvegarde de clé privée et sa phrase séparément. Testez la restauration d’un coffre avant de compter sur cette clé.",
			"Keep the private key backup and its passphrase separately. Test restoring a vault before relying on this key.")),
		key,
		wrappingLabel(d.t("Empreinte de la clé · ", "Key fingerprint · ")+fingerprint),
		container.NewHBox(copyKey, exportKey, useKey),
	)
	popup := dialog.NewCustom(d.t("Clé publique post-quantique", "Post-quantum public key"), d.t("Fermer", "Close"), content, d.window)
	exportKey.OnTapped = func() {
		popup.Hide()
		d.exportPublicKey(publicKey)
	}
	useKey.OnTapped = func() {
		var err error
		if recovery {
			err = d.encrypt.setRecoveryRecipient(publicKey)
		} else {
			err = d.encrypt.setRecipient(publicKey)
		}
		if err != nil {
			d.showError(err)
			return
		}
		popup.Hide()
	}
	popup.Resize(fyne.NewSize(540, 270))
	popup.Show()
}

func (d *desktop) exportPublicKey(publicKey string) {
	submit := widget.NewButton(d.t("Exporter", "Export"), nil)
	submit.Importance = widget.HighImportance
	var output *outputPicker
	refresh := func() {
		_, err := output.finalPath()
		setEnabled(err == nil, submit)
	}
	output = newOutputPicker(d, d.t("Nom de la clé publique", "Public key name"), d.t("Cle-publique-KyberVault", "KyberVault-public-key"), refresh)
	output.suffix.SetText(".txt")
	box := container.NewVBox(output.content, container.NewHBox(submit))
	popup := dialog.NewCustom(d.t("Exporter la clé publique", "Export public key"), d.t("Fermer", "Close"), box, d.window)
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
		dialog.ShowInformation(d.t("Clé publique exportée", "Public key exported"), path, d.window)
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
