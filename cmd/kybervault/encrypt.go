package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

type encryptView struct {
	desktop       *desktop
	content       fyne.CanvasObject
	selection     fyne.CanvasObject
	action        fyne.CanvasObject
	sources       []string
	directories   map[string]bool
	list          *fyne.Container
	sourceScroll  *container.Scroll
	removeButtons []toggler
	sourceCount   *widget.Label

	mode         vault.Mode
	parano       *widget.Check
	paranoPhrase string
	recipient    string
	fingerprint  string
	keyState     *widget.Label
	chooseKey    *widget.Button

	output           *outputPicker
	outputState      *widget.Label
	changeOutput     *widget.Button
	outputCustomized bool
	submit           *widget.Button
	actionHint       *widget.Label
}

func newEncryptView(d *desktop) *encryptView {
	e := &encryptView{desktop: d, mode: vault.ModeHybrid}
	e.sourceCount = wrappingLabel("")
	e.list = container.NewVBox()
	e.sourceScroll = container.NewVScroll(e.list)
	e.selection = container.NewVBox(e.sourceCount, e.sourceScroll)
	e.selection.Hide()

	e.keyState = pathLabel("")
	e.chooseKey = widget.NewButton("Choisir une clé", e.showRecipientDialog)
	e.parano = widget.NewCheck("Mode Parano", func(enabled bool) {
		e.mode = vault.ModeHybrid
		if enabled {
			e.mode = vault.ModeParano
		} else {
			e.paranoPhrase = ""
		}
		e.refresh()
	})
	keyRow := container.NewBorder(nil, nil, nil, e.chooseKey, e.keyState)
	paranoRow := container.NewBorder(nil, nil, e.parano, nil, wrappingLabel("Ajoute une phrase secrète au coffre."))

	e.output = newOutputPicker(d, "Nom du coffre", "Coffre", e.refresh)
	e.outputState = pathLabel("")
	e.changeOutput = widget.NewButton("Modifier", e.showDestinationDialog)
	outputRow := container.NewBorder(nil, nil, nil, e.changeOutput, e.outputState)
	e.content = vaultCard("", workspaceInset(8, 8, 8, 8, container.NewVBox(keyRow, paranoRow, widget.NewSeparator(), outputRow)))

	e.submit = widget.NewButton("Chiffrer", e.submitEncrypt)
	e.submit.Importance = widget.HighImportance
	e.actionHint = wrappingLabel("")
	e.action = container.NewBorder(nil, nil, nil, e.submit, e.actionHint)
	e.refresh()
	return e
}

func (e *encryptView) addSources(paths []string) error {
	if e.desktop.job != nil || len(paths) == 0 {
		return nil
	}
	normalized, err := vault.NormalizeSources(slices.Concat(e.sources, paths))
	if err != nil {
		return err
	}
	if !slices.Equal(e.sources, normalized) {
		e.paranoPhrase = ""
	}
	e.directories = make(map[string]bool, len(normalized))
	for _, path := range normalized {
		if info, err := os.Lstat(path); err == nil {
			e.directories[path] = info.IsDir()
		}
	}
	e.sources = normalized
	e.refreshSources()
	e.refresh()
	return nil
}

func (e *encryptView) clearSources() {
	e.sources = nil
	e.directories = nil
	e.paranoPhrase = ""
	e.refreshSources()
	e.refresh()
}

func (e *encryptView) refreshSources() {
	e.list.RemoveAll()
	e.removeButtons = nil
	setVisible(e.selection, len(e.sources) != 0)
	if !e.outputCustomized {
		e.output.directory = ""
		e.output.location.SetText("Aucun dossier choisi")
		if len(e.sources) != 0 {
			e.output.directory = filepath.Dir(e.sources[0])
			e.output.location.SetText(e.output.directory)
		}
	}
	if len(e.sources) == 0 {
		e.sourceCount.SetText("")
		return
	}
	count := "1 élément sélectionné"
	if len(e.sources) > 1 {
		count = fmt.Sprintf("%d éléments sélectionnés", len(e.sources))
	}
	e.sourceCount.SetText(count)
	for index, path := range e.sources {
		icon, kind := theme.FileIcon(), "Fichier"
		if e.directories[path] {
			icon, kind = theme.FolderIcon(), "Dossier"
		}
		label := pathLabel(filepath.Base(path) + "  ·  " + kind)
		remove := widget.NewButton("Retirer", func() {
			if e.desktop.job != nil {
				return
			}
			if len(e.sources) == 1 {
				e.desktop.clearSelection()
				return
			}
			e.sources = slices.Delete(e.sources, index, index+1)
			e.paranoPhrase = ""
			e.refreshSources()
			e.refresh()
			e.desktop.selectionUpdated()
		})
		e.removeButtons = append(e.removeButtons, remove)
		e.list.Add(container.NewBorder(nil, nil, widget.NewIcon(icon), remove, label))
	}
	e.sourceScroll.SetMinSize(fyne.NewSize(0, min(e.list.MinSize().Height, 130)))
}

func (e *encryptView) setRecipient(recipient string) error {
	recipient = strings.TrimSpace(recipient)
	fingerprint, err := vault.RecipientFingerprint(recipient)
	if err != nil {
		return err
	}
	if e.recipient != recipient {
		e.paranoPhrase = ""
	}
	e.recipient, e.fingerprint = recipient, fingerprint
	e.refresh()
	return nil
}

func (e *encryptView) showRecipientDialog() {
	d := e.desktop
	if d.job != nil {
		return
	}
	entry := widget.NewEntry()
	entry.SetPlaceHolder("age1pq1…")
	entry.SetText(e.recipient)
	fingerprint := wrappingLabel("")
	useKey := widget.NewButton("Utiliser cette clé", nil)
	useKey.Importance = widget.HighImportance
	update := func(value string) {
		mark, err := vault.RecipientFingerprint(strings.TrimSpace(value))
		setEnabled(err == nil, useKey)
		switch {
		case value == "":
			fingerprint.SetText("")
		case err != nil:
			fingerprint.SetText("Clé publique post-quantique invalide.")
		default:
			fingerprint.SetText("Empreinte de la clé : " + mark)
		}
	}
	entry.OnChanged = update
	update(entry.Text)
	importKey := widget.NewButton("Importer un fichier", func() { e.pickRecipient(entry.SetText) })
	createKey := widget.NewButton("Créer une clé", nil)
	box := container.NewVBox(
		field("Clé publique du destinataire", entry),
		fingerprint,
		container.NewHBox(importKey, createKey),
		container.NewHBox(useKey),
	)
	popup := dialog.NewCustom("Choisir une clé", "Fermer", box, d.window)
	createKey.OnTapped = func() {
		popup.Hide()
		d.showKeyDialog()
	}
	useKey.OnTapped = func() {
		if err := e.setRecipient(entry.Text); err != nil {
			d.showError(err)
			return
		}
		popup.Hide()
	}
	popup.Resize(fyne.NewSize(540, 255))
	popup.Show()
	d.window.Canvas().Focus(entry)
}

func (e *encryptView) pickRecipient(selected func(string)) {
	e.desktop.pickFile("Importer une clé publique", func(path string) {
		file, err := os.Open(path)
		if err != nil {
			e.desktop.showError(err)
			return
		}
		const maxSize = 16 * 1024
		key, readErr := io.ReadAll(io.LimitReader(file, maxSize+1))
		if err := errors.Join(readErr, file.Close()); err != nil {
			e.desktop.showError(err)
			return
		}
		if len(key) > maxSize {
			e.desktop.showError(errors.New("Le fichier de clé publique est trop volumineux."))
			return
		}
		recipient := strings.TrimSpace(string(key))
		if _, err := vault.RecipientFingerprint(recipient); err != nil {
			e.desktop.showError(errors.New("Le fichier ne contient pas une clé publique post-quantique valide."))
			return
		}
		selected(recipient)
	})
}

func (e *encryptView) showDestinationDialog() {
	d := e.desktop
	if d.job != nil {
		return
	}
	var draft *outputPicker
	confirm := widget.NewButton("Utiliser cette destination", nil)
	confirm.Importance = widget.HighImportance
	validate := func() {
		_, err := draft.finalPath()
		setEnabled(err == nil, confirm)
	}
	draft = newOutputPicker(d, "Nom du coffre", e.output.name.Text, validate)
	draft.directory = e.output.directory
	draft.location.SetText(e.output.location.Text)
	draft.suffix.SetText(e.output.suffix.Text)
	popup := dialog.NewCustom("Destination du coffre", "Fermer", container.NewVBox(draft.content, container.NewHBox(confirm)), d.window)
	confirm.OnTapped = func() {
		path, err := draft.finalPath()
		if err != nil {
			d.showError(err)
			return
		}
		e.setOutputPath(path)
		popup.Hide()
	}
	validate()
	popup.Resize(fyne.NewSize(525, 240))
	popup.Show()
	d.window.Canvas().Focus(draft.name)
}

func (e *encryptView) setOutputPath(path string) {
	e.outputCustomized = true
	e.output.directory = filepath.Dir(path)
	e.output.location.SetText(e.output.directory)
	e.output.name.SetText(strings.TrimSuffix(filepath.Base(path), e.output.suffix.Text))
	e.refresh()
}

func (e *encryptView) refresh() {
	busy := e.desktop.job != nil
	setEnabled(!busy, e.chooseKey, e.parano, e.changeOutput)
	setEnabled(!busy, e.removeButtons...)
	if e.recipient == "" {
		e.keyState.SetText("Aucune clé publique sélectionnée")
		e.chooseKey.SetText("Choisir une clé")
	} else {
		short := strings.SplitN(e.fingerprint, " ", 3)
		e.keyState.SetText("Clé post-quantique · " + strings.Join(short[:min(len(short), 2)], " "))
		e.chooseKey.SetText("Changer la clé")
	}

	suffix := ".tar.age"
	if e.mode == vault.ModeParano {
		suffix = ".tar.age.pgp"
	}
	e.output.suffix.SetText(suffix)
	path, outputErr := e.output.finalPath()
	if outputErr == nil {
		e.outputState.SetText(filepath.Base(path) + "  —  " + filepath.Dir(path))
	} else {
		e.outputState.SetText("Aucune destination choisie")
	}

	var invalid string
	switch {
	case len(e.sources) == 0:
		invalid = "Ajoutez au moins un fichier ou un dossier."
	case e.recipient == "":
		invalid = "Choisissez la clé publique du destinataire."
	case outputErr != nil:
		invalid = outputErr.Error()
	}
	e.actionHint.SetText(invalid)
	setVisible(e.actionHint, invalid != "")
	setEnabled(!busy && invalid == "", e.submit)
}

func (e *encryptView) submitEncrypt() {
	if e.desktop.job != nil || e.submit.Disabled() {
		return
	}
	path, err := e.output.finalPath()
	if err != nil {
		e.desktop.showError(err)
		return
	}
	req := vault.EncryptRequest{
		Sources:     slices.Clone(e.sources),
		Destination: path,
		Mode:        e.mode,
		Recipient:   e.recipient,
	}
	if e.mode == vault.ModeParano {
		e.confirmParano(req)
		return
	}
	e.run(req)
}

func (e *encryptView) confirmParano(req vault.EncryptRequest) {
	d := e.desktop
	if e.paranoPhrase == "" {
		phrase, err := vault.GeneratePassphrase()
		if err != nil {
			d.showError(err)
			return
		}
		e.paranoPhrase = phrase
	}
	secret := e.paranoPhrase
	phrase := widget.NewPasswordEntry()
	phrase.SetText(secret)
	phrase.OnChanged = func(string) { phrase.SetText(secret) }
	copyPhrase := widget.NewButton("Copier", func() { d.copy(secret) })
	start := widget.NewButton("Chiffrer", nil)
	start.Importance = widget.HighImportance
	start.Disable()
	saved := widget.NewCheck("J’ai sauvegardé cette phrase séparément", func(checked bool) { setEnabled(checked, start) })
	box := container.NewVBox(
		wrappingLabel("Pour restaurer ce coffre, vous devrez présenter cette phrase et la clé privée du destinataire."),
		field("Phrase générée pour ce coffre", container.NewBorder(nil, nil, nil, copyPhrase, phrase)),
		wrappingLabel("La phrase copiée peut rester dans l’historique du presse-papiers."),
		saved,
		container.NewHBox(start),
	)
	popup := dialog.NewCustom("Sauvegarder la phrase Parano", "Fermer", box, d.window)
	popup.SetOnClosed(func() {
		phrase.OnChanged = nil
		phrase.SetText("")
	})
	start.OnTapped = func() {
		req.Passphrase = secret
		popup.Hide()
		e.run(req)
	}
	popup.Resize(fyne.NewSize(550, 265))
	popup.Show()
}

func (e *encryptView) run(req vault.EncryptRequest) {
	e.desktop.start(
		"Préparation du coffre…",
		func(ctx context.Context, progress func(vault.Progress)) error {
			return vault.Encrypt(ctx, req, progress)
		},
		func() { e.paranoPhrase = "" },
		"Coffre créé. Vos sources sont toujours à leur emplacement.",
		filepath.Dir(req.Destination),
	)
}
