package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

type restoreView struct {
	desktop       *desktop
	content       fyne.CanvasObject
	archive       string
	archiveLabel  *widget.Label
	archiveButton *widget.Button
	mode          vault.Mode
	modeLabel     *widget.Label
	passphrase    *widget.Entry
	passphraseBox *fyne.Container
	key           string
	keyLabel      *widget.Label
	keyButton     *widget.Button
	keyPassphrase *widget.Entry
	keyBox        *fyne.Container
	output        *outputPicker
	submit        *widget.Button
	actionHint    *widget.Label
}

func newRestoreView(d *desktop) *restoreView {
	r := &restoreView{desktop: d}
	r.archiveLabel = pathLabel("Déposez un coffre dans cette fenêtre.")
	r.archiveButton = widget.NewButtonWithIcon("Choisir un coffre", theme.FolderOpenIcon(), r.chooseArchive)
	r.modeLabel = wrappingLabel("")
	archive := vaultCard("Coffre à déchiffrer", container.NewVBox(
		container.NewBorder(nil, nil, nil, r.archiveButton, r.archiveLabel),
		r.modeLabel,
	))

	r.passphrase = widget.NewPasswordEntry()
	r.passphrase.OnChanged = func(string) { r.refresh() }
	r.passphraseBox = field("Phrase du coffre", r.passphrase)
	r.keyLabel = pathLabel("Aucune sauvegarde de clé choisie")
	r.keyButton = widget.NewButton("Choisir une clé privée", r.chooseKey)
	r.keyPassphrase = widget.NewPasswordEntry()
	r.keyPassphrase.OnChanged = func(string) { r.refresh() }
	r.keyBox = container.NewVBox(
		field("Sauvegarde de la clé privée", container.NewBorder(nil, nil, nil, r.keyButton, r.keyLabel)),
		field("Phrase de la sauvegarde de clé", r.keyPassphrase),
	)
	r.output = newOutputPicker(d, "Nom du nouveau dossier", "Restauration", r.refresh)
	r.submit = widget.NewButton("Déchiffrer", r.submitRestore)
	r.submit.Importance = widget.HighImportance
	r.actionHint = wrappingLabel("")
	action := container.NewBorder(nil, nil, nil, r.submit, r.actionHint)
	body := container.NewVBox(
		archive,
		r.passphraseBox,
		r.keyBox,
		vaultCard("Destination", r.output.content),
	)
	r.content = container.NewBorder(nil, container.NewPadded(action), nil, nil, container.NewVScroll(container.NewPadded(body)))
	r.refresh()
	return r
}

func (r *restoreView) chooseArchive() {
	if r.desktop.job != nil {
		return
	}
	r.desktop.pickFile("Choisir un coffre à restaurer", r.setArchive)
}

func (r *restoreView) setArchive(path string) {
	info, err := os.Lstat(path)
	if err != nil {
		r.desktop.showError(err)
		return
	}
	if !info.Mode().IsRegular() {
		r.desktop.showError(errors.New("Sélectionnez un fichier de coffre."))
		return
	}
	mode, err := vault.Inspect(path)
	if err != nil {
		r.desktop.showError(fmt.Errorf("Le coffre n’a pas pu être reconnu : %w", err))
		return
	}
	switch mode {
	case vault.ModePassphrase:
		r.modeLabel.SetText("Protection détectée : phrase secrète")
	case vault.ModeHybrid:
		r.modeLabel.SetText("Protection détectée : post-quantique")
	case vault.ModeParano:
		r.modeLabel.SetText("Protection détectée : Parano")
	default:
		r.desktop.showError(errors.New("La protection de ce coffre n’est pas reconnue."))
		return
	}
	if path != r.archive {
		r.passphrase.SetText("")
	}
	r.archive, r.mode = path, mode
	r.archiveLabel.SetText(path)
	r.refresh()
}

func (r *restoreView) chooseKey() {
	if r.desktop.job != nil {
		return
	}
	r.desktop.pickFile("Choisir une sauvegarde de clé privée", func(path string) {
		if path != r.key {
			r.keyPassphrase.SetText("")
		}
		r.key = path
		r.keyLabel.SetText(path)
		r.refresh()
	})
}

func (r *restoreView) refresh() {
	busy := r.desktop.job != nil
	setEnabled(!busy, r.archiveButton, r.passphrase, r.keyButton, r.keyPassphrase)
	r.output.setEnabled(!busy)
	needsPassphrase := r.mode == vault.ModePassphrase || r.mode == vault.ModeParano
	needsKey := r.mode == vault.ModeHybrid || r.mode == vault.ModeParano
	setVisible(r.passphraseBox, needsPassphrase)
	setVisible(r.keyBox, needsKey)
	var invalid string
	_, outputErr := r.output.finalPath()
	switch {
	case r.archive == "":
		invalid = "Choisissez un coffre."
	case needsPassphrase && r.passphrase.Text == "":
		invalid = "Saisissez la phrase du coffre."
	case needsKey && (r.key == "" || r.keyPassphrase.Text == ""):
		invalid = "Sélectionnez la sauvegarde de clé et saisissez sa phrase."
	case outputErr != nil:
		invalid = outputErr.Error()
	}
	r.actionHint.SetText(invalid)
	setEnabled(!busy && invalid == "", r.submit)
}

func (r *restoreView) submitRestore() {
	if r.desktop.job != nil || r.submit.Disabled() {
		return
	}
	path, err := r.output.finalPath()
	if err != nil {
		r.desktop.showError(err)
		return
	}
	req := vault.DecryptRequest{Archive: r.archive, Destination: path}
	if r.mode == vault.ModePassphrase || r.mode == vault.ModeParano {
		req.Passphrase = r.passphrase.Text
	}
	if r.mode == vault.ModeHybrid || r.mode == vault.ModeParano {
		req.IdentityFile = r.key
		req.IdentityPassphrase = r.keyPassphrase.Text
	}
	r.desktop.start(
		"Ouverture du coffre…",
		func(ctx context.Context, progress func(vault.Progress)) error {
			return vault.Decrypt(ctx, req, progress)
		},
		func() {
			r.passphrase.SetText("")
			r.keyPassphrase.SetText("")
		},
		"Le coffre a été restauré dans le nouveau dossier.",
		path,
	)
}
