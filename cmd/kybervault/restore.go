package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

type restoreView struct {
	desktop        *desktop
	selection      fyne.CanvasObject
	content        fyne.CanvasObject
	action         fyne.CanvasObject
	archive        string
	archiveLabel   *widget.Label
	removeArchive  *widget.Button
	mode           vault.Mode
	passphrase     *widget.Entry
	passphraseBox  *fyne.Container
	key            string
	keyLabel       *widget.Label
	keyButton      *widget.Button
	keyPassphrase  *widget.Entry
	keyPassBox     *fyne.Container
	keyBox         *fyne.Container
	destination    *fyne.Container
	output         *outputPicker
	outputSummary  *widget.Label
	outputToggle   *widget.Button
	outputExpanded bool
	submit         *widget.Button
	actionHint     *widget.Label
}

func newRestoreView(d *desktop) *restoreView {
	r := &restoreView{desktop: d}
	r.archiveLabel = pathLabel("")
	r.removeArchive = widget.NewButton("Retirer", func() { d.clearSelection() })
	r.selection = container.NewBorder(nil, nil, widget.NewIcon(theme.FileIcon()), r.removeArchive, r.archiveLabel)

	r.passphrase = widget.NewPasswordEntry()
	r.passphrase.OnChanged = func(string) { r.refresh() }
	r.passphraseBox = field("Phrase du coffre", r.passphrase)
	r.keyLabel = pathLabel("Clé privée")
	r.keyButton = widget.NewButton("Choisir la clé", r.chooseKey)
	r.keyPassphrase = widget.NewPasswordEntry()
	r.keyPassphrase.OnChanged = func(string) { r.refresh() }
	r.keyPassBox = field("Phrase de la clé privée", r.keyPassphrase)
	r.keyBox = container.NewVBox(
		container.NewBorder(nil, nil, nil, r.keyButton, r.keyLabel),
		r.keyPassBox,
	)
	r.output = newOutputPicker(d, "Nom du nouveau dossier", "Restauration", r.refresh)
	r.outputSummary = pathLabel("")
	r.outputToggle = widget.NewButton("Modifier", func() {
		r.outputExpanded = !r.outputExpanded
		r.refresh()
	})
	r.destination = field("Destination", container.NewVBox(
		container.NewBorder(nil, nil, widget.NewIcon(theme.FolderIcon()), r.outputToggle, r.outputSummary),
		r.output.content,
	))
	r.submit = widget.NewButton("Déchiffrer", r.submitRestore)
	r.submit.Importance = widget.HighImportance
	r.actionHint = wrappingLabel("")
	r.action = container.NewBorder(nil, nil, nil, r.submit, r.actionHint)
	r.content = vaultCard("", workspaceInset(8, 8, 8, 8, container.NewVBox(r.passphraseBox, r.keyBox, r.destination)))
	r.refresh()
	return r
}

func (r *restoreView) useArchive(path string, mode vault.Mode) {
	switch mode {
	case vault.ModePassphrase, vault.ModeHybrid, vault.ModeParano:
	default:
		r.desktop.showError(errors.New("La protection de ce coffre n’est pas reconnue."))
		return
	}
	if path == r.archive && mode == r.mode {
		return
	}
	r.clearArchive()
	r.archive, r.mode = path, mode
	r.archiveLabel.SetText(filepath.Base(path))
	r.output.directory = filepath.Dir(path)
	r.output.location.SetText(r.output.directory)
	r.output.name.SetText(restoreFolderName(filepath.Base(path)))
	r.refresh()
}

func (r *restoreView) clearArchive() {
	r.archive, r.mode = "", ""
	r.archiveLabel.SetText("")
	r.key = ""
	r.keyLabel.SetText("Clé privée")
	r.passphrase.SetText("")
	r.keyPassphrase.SetText("")
	r.outputExpanded = false
	r.output.directory = ""
	r.output.location.SetText("Aucun dossier choisi")
	r.output.name.SetText("Restauration")
	r.refresh()
}

func restoreFolderName(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".tar.age.pgp", ".tar.age", ".age.pgp", ".age", ".pgp"} {
		if strings.HasSuffix(lower, suffix) {
			name = name[:len(name)-len(suffix)]
			break
		}
	}
	name = strings.TrimSpace(name)
	suggestion := name + " restauré"
	if name != "" && len(suggestion) <= 255 && utf8.ValidString(suggestion) {
		if _, err := validOutputName(suggestion, ""); err == nil {
			return suggestion
		}
	}
	return "Restauration"
}

func (r *restoreView) chooseKey() {
	if r.desktop.job != nil {
		return
	}
	archive := r.archive
	r.desktop.pickFile("Choisir une sauvegarde de clé privée", func(path string) {
		if r.archive != archive || r.desktop.job != nil {
			return
		}
		if path != r.key {
			r.keyPassphrase.SetText("")
		}
		r.key = path
		r.keyLabel.SetText("Clé privée · " + filepath.Base(path))
		r.refresh()
	})
}

func (r *restoreView) refresh() {
	busy := r.desktop.job != nil
	setEnabled(!busy, r.removeArchive, r.passphrase, r.keyButton, r.keyPassphrase, r.outputToggle)
	r.output.setEnabled(!busy)
	needsPassphrase := r.mode == vault.ModePassphrase || r.mode == vault.ModeParano
	needsKey := r.mode == vault.ModeHybrid || r.mode == vault.ModeParano
	setVisible(r.selection, r.archive != "")
	setVisible(r.passphraseBox, needsPassphrase)
	setVisible(r.keyBox, needsKey)
	setVisible(r.keyPassBox, needsKey && r.key != "")
	setVisible(r.destination, r.archive != "")
	setVisible(r.output.content, r.outputExpanded)
	if r.outputExpanded {
		r.outputToggle.SetText("Masquer")
	} else {
		r.outputToggle.SetText("Modifier")
	}
	path, outputErr := r.output.finalPath()
	if outputErr == nil {
		r.outputSummary.SetText(filepath.Base(path) + "  ·  " + filepath.Dir(path))
	} else {
		r.outputSummary.SetText("Destination à définir")
	}
	var invalid string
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
