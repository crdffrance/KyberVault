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

const (
	passphraseLabel = "Phrase secrète"
	hybridLabel     = "Post-quantique"
	paranoLabel     = "Parano"
)

type encryptView struct {
	desktop              *desktop
	content              fyne.CanvasObject
	sources              []string
	directories          map[string]bool
	list                 *fyne.Container
	sourceScroll         *container.Scroll
	removeButtons        []toggler
	sourceCount          *widget.Label
	fileButton           *widget.Button
	folderButton         *widget.Button
	modePicker           *widget.RadioGroup
	mode                 vault.Mode
	modeHelp             *widget.Label
	phrase               *widget.Entry
	confirmation         *widget.Entry
	confirmationBox      *fyne.Container
	generatedPhrase      string
	saved                *widget.Check
	newPhrase            *widget.Button
	copyPhrase           *widget.Button
	phraseBox            *fyne.Container
	recipient            *widget.Entry
	recipientFingerprint *widget.Label
	recipientBox         *fyne.Container
	importRecipient      *widget.Button
	createKey            *widget.Button
	output               *outputPicker
	submit               *widget.Button
	actionHint           *widget.Label
	paranoPhrase         string
}

func newEncryptView(d *desktop) *encryptView {
	e := &encryptView{desktop: d, mode: vault.ModePassphrase}
	e.sourceCount = wrappingLabel("Déposez des fichiers et des dossiers dans cette fenêtre.")
	e.fileButton = widget.NewButtonWithIcon("Ajouter un fichier", theme.FileIcon(), e.addFile)
	e.folderButton = widget.NewButtonWithIcon("Ajouter un dossier", theme.FolderIcon(), e.addFolder)
	e.list = container.NewVBox()
	e.sourceScroll = container.NewVScroll(e.list)
	e.sourceScroll.Hide()
	sources := vaultCard("Fichiers et dossiers", container.NewVBox(
		e.sourceCount,
		container.NewHBox(e.fileButton, e.folderButton),
		e.sourceScroll,
	))

	e.phrase = widget.NewPasswordEntry()
	e.confirmation = widget.NewPasswordEntry()
	e.confirmationBox = field("Confirmer la phrase", e.confirmation)
	e.saved = widget.NewCheck("J’ai sauvegardé ma phrase secrète", func(bool) { e.refresh() })
	e.newPhrase = widget.NewButton("Générer une phrase", e.generateStandardPhrase)
	copyNotice := wrappingLabel("Phrase copiée. Le presse-papiers peut en conserver une copie.")
	copyNotice.Hide()
	e.copyPhrase = widget.NewButton("Copier", func() {
		d.copy(e.phrase.Text)
		copyNotice.Show()
	})
	e.phrase.OnChanged = func(string) {
		copyNotice.Hide()
		e.saved.SetChecked(false)
		e.refresh()
	}
	e.confirmation.OnChanged = func(string) { e.refresh() }
	e.phraseBox = container.NewVBox(
		field("Phrase du coffre", container.NewBorder(nil, nil, nil, e.copyPhrase, e.phrase)),
		e.confirmationBox,
		container.NewHBox(e.newPhrase, e.saved),
		copyNotice,
	)

	e.recipient = widget.NewEntry()
	e.recipient.SetPlaceHolder("age1pq1…")
	e.recipient.OnChanged = func(string) { e.refresh() }
	e.recipientFingerprint = wrappingLabel("")
	e.importRecipient = widget.NewButton("Importer une clé publique", e.pickRecipient)
	e.createKey = widget.NewButton("Créer une clé", d.showKeyDialog)
	e.recipientBox = container.NewVBox(
		field("Clé publique post-quantique", e.recipient),
		container.NewHBox(e.importRecipient, e.createKey),
		e.recipientFingerprint,
	)
	e.modeHelp = wrappingLabel("")
	e.modePicker = widget.NewRadioGroup([]string{passphraseLabel, hybridLabel, paranoLabel}, e.setMode)
	e.modePicker.Horizontal = true
	protection := vaultCard("Protection", container.NewVBox(e.modePicker, e.modeHelp, e.phraseBox, e.recipientBox))

	e.output = newOutputPicker(d, "Nom du coffre", "Coffre", e.refresh)
	e.submit = widget.NewButton("Chiffrer", e.submitEncrypt)
	e.submit.Importance = widget.HighImportance
	e.actionHint = wrappingLabel("")
	action := container.NewBorder(nil, nil, nil, e.submit, e.actionHint)
	body := container.NewVBox(sources, protection, vaultCard("Destination", e.output.content))
	e.content = container.NewBorder(nil, container.NewPadded(action), nil, nil, container.NewVScroll(container.NewPadded(body)))
	e.modePicker.SetSelected(passphraseLabel)
	if generated, err := vault.GeneratePassphrase(); err == nil {
		e.setStandardPhrase(generated)
	}
	e.refresh()
	return e
}

func (e *encryptView) addFile() {
	if e.desktop.job != nil {
		return
	}
	e.desktop.pickFile("Ajouter un fichier", func(path string) { e.addSources([]string{path}) })
}

func (e *encryptView) addFolder() {
	if e.desktop.job != nil {
		return
	}
	e.desktop.pickFolder("Ajouter un dossier", func(path string) { e.addSources([]string{path}) })
}

func (e *encryptView) addSources(paths []string) {
	if e.desktop.job != nil {
		return
	}
	normalized, err := vault.NormalizeSources(slices.Concat(e.sources, paths))
	if err != nil {
		e.desktop.showError(err)
		return
	}
	e.directories = make(map[string]bool, len(normalized))
	for _, path := range normalized {
		info, err := os.Lstat(path)
		if err == nil {
			e.directories[path] = info.IsDir()
		}
	}
	e.sources = normalized
	e.refreshSources()
	e.refresh()
}

func (e *encryptView) refreshSources() {
	e.list.RemoveAll()
	e.removeButtons = nil
	if len(e.sources) == 0 {
		e.sourceScroll.Hide()
		e.sourceCount.SetText("Déposez des fichiers et des dossiers dans cette fenêtre.")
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
		label := pathLabel(kind + "  ·  " + filepath.Base(path) + "  —  " + filepath.Dir(path))
		remove := widget.NewButton("Retirer", func() {
			if e.desktop.job != nil {
				return
			}
			e.sources = slices.Delete(e.sources, index, index+1)
			e.refreshSources()
			e.refresh()
		})
		e.removeButtons = append(e.removeButtons, remove)
		e.list.Add(container.NewBorder(nil, nil, widget.NewIcon(icon), remove, label))
	}
	e.sourceScroll.SetMinSize(fyne.NewSize(0, min(e.list.MinSize().Height, 130)))
	e.sourceScroll.Show()
}

func (e *encryptView) setMode(label string) {
	mode := vault.ModePassphrase
	switch label {
	case hybridLabel:
		mode = vault.ModeHybrid
	case paranoLabel:
		mode = vault.ModeParano
	}
	if e.mode == vault.ModeParano && mode != vault.ModeParano {
		e.paranoPhrase = ""
	}
	e.mode = mode
	e.refresh()
}

func (e *encryptView) generateStandardPhrase() {
	phrase, err := vault.GeneratePassphrase()
	if err != nil {
		e.desktop.showError(err)
		return
	}
	e.setStandardPhrase(phrase)
}

func (e *encryptView) setStandardPhrase(phrase string) {
	e.generatedPhrase = phrase
	e.phrase.SetText(phrase)
	e.confirmation.SetText("")
	e.saved.SetChecked(false)
}

func (e *encryptView) pickRecipient() {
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
		e.recipient.SetText(recipient)
	})
}

func (e *encryptView) refresh() {
	busy := e.desktop.job != nil
	setEnabled(!busy, e.fileButton, e.folderButton, e.modePicker, e.phrase, e.confirmation,
		e.saved, e.newPhrase, e.recipient, e.importRecipient, e.createKey)
	setEnabled(!busy && e.phrase.Text != "", e.copyPhrase)
	setEnabled(!busy, e.removeButtons...)
	e.output.setEnabled(!busy)
	setVisible(e.phraseBox, e.mode == vault.ModePassphrase)
	setVisible(e.recipientBox, e.mode != vault.ModePassphrase)
	setVisible(e.modeHelp, e.mode != vault.ModePassphrase)
	confirmationRequired := e.generatedPhrase == "" || e.phrase.Text != e.generatedPhrase
	setVisible(e.confirmationBox, confirmationRequired)

	suffix, action := ".tar.age", "Chiffrer"
	switch e.mode {
	case vault.ModeHybrid:
		e.modeHelp.SetText("Seule la clé privée correspondant à cette clé publique ouvre le coffre.")
	case vault.ModeParano:
		suffix, action = ".tar.age.pgp", "Préparer le coffre"
		e.modeHelp.SetText("La restauration exigera la clé privée et une phrase secrète différente, générée pour ce coffre.")
	}
	e.output.suffix.SetText(suffix)
	e.submit.SetText(action)

	validRecipient := false
	if e.mode != vault.ModePassphrase {
		fingerprint, err := vault.RecipientFingerprint(strings.TrimSpace(e.recipient.Text))
		validRecipient = err == nil
		switch {
		case e.recipient.Text == "":
			e.recipientFingerprint.SetText("")
		case validRecipient:
			e.recipientFingerprint.SetText("Empreinte de la clé : " + fingerprint)
		default:
			e.recipientFingerprint.SetText("Clé post-quantique invalide.")
		}
	}
	var invalid string
	_, outputErr := e.output.finalPath()
	switch {
	case len(e.sources) == 0:
		invalid = "Ajoutez au moins un fichier ou un dossier."
	case e.mode != vault.ModePassphrase && !validRecipient:
		invalid = "Ajoutez la clé publique du destinataire."
	case e.mode == vault.ModePassphrase && (e.phrase.Text == "" || confirmationRequired && e.confirmation.Text != e.phrase.Text):
		invalid = "Saisissez et confirmez la même phrase secrète."
	case e.mode == vault.ModePassphrase && !e.saved.Checked:
		invalid = "Confirmez que vous avez sauvegardé votre phrase."
	case outputErr != nil:
		invalid = outputErr.Error()
	}
	e.actionHint.SetText(invalid)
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
	}
	if e.mode == vault.ModePassphrase {
		req.Passphrase = e.phrase.Text
	} else {
		req.Recipient = strings.TrimSpace(e.recipient.Text)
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
	phrase := widget.NewPasswordEntry()
	phrase.SetText(e.paranoPhrase)
	phrase.OnChanged = func(string) { phrase.SetText(e.paranoPhrase) }
	copyPhrase := widget.NewButton("Copier", func() { d.copy(e.paranoPhrase) })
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
		req.Passphrase = e.paranoPhrase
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
		func() {
			e.paranoPhrase = ""
			if req.Mode == vault.ModePassphrase {
				e.setStandardPhrase("")
				e.generateStandardPhrase()
			}
		},
		"Coffre créé. Vos sources sont toujours à leur emplacement.",
		filepath.Dir(req.Destination),
	)
}
