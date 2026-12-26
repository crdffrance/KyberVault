package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

	mode                vault.Mode
	passphraseOnly      bool
	protection          *widget.Select
	keyControls         *fyne.Container
	modeControls        *fyne.Container
	parano              *widget.Check
	ultra               *widget.Check
	paranoPhrase        string
	recipient           string
	fingerprint         string
	keyState            *widget.Label
	chooseKey           *widget.Button
	recoveryRecipient   string
	recoveryFingerprint string
	recoveryState       *widget.Label
	chooseRecovery      *widget.Button
	randomName          *widget.Check
	ordinaryName        string
	padding             *widget.Check
	compression         *widget.Check
	split               *widget.Select
	recovery            *widget.Check
	archiveOptions      *widget.Accordion
	keyFile             string
	keyFileState        *widget.Label
	keyFileBox          *fyne.Container
	chooseKeyFile       *widget.Button
	createKeyFile       *widget.Button
	clearKeyFile        *widget.Button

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

	keyMode := d.t("Clé post-quantique", "Post-quantum key")
	passphraseMode := d.t("Phrase secrète", "Passphrase")
	e.protection = widget.NewSelect([]string{keyMode, passphraseMode}, func(selected string) {
		e.setCredentialMode(selected == passphraseMode)
	})
	protectionLabel := widget.NewLabelWithStyle(d.t("Protection", "Protection"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	protectionRow := container.NewBorder(nil, nil, protectionLabel, nil, e.protection)
	e.keyState = wrappingLabel("")
	e.chooseKey = widget.NewButton(d.t("Choisir une clé", "Choose a key"), e.showRecipientDialog)
	e.recoveryState = wrappingLabel("")
	e.chooseRecovery = widget.NewButton(d.t("Ajouter une clé de secours", "Add a recovery key"), e.showRecoveryDialog)
	e.randomName = widget.NewCheck(d.t("Nom de coffre aléatoire", "Random vault name"), func(enabled bool) {
		if enabled {
			e.ordinaryName = e.output.name.Text
			e.output.name.SetText(rand.Text())
		} else {
			e.output.name.SetText(e.ordinaryName)
			e.ordinaryName = ""
		}
	})
	e.padding = widget.NewCheck(d.t("Arrondir la taille du coffre", "Round vault size"), func(bool) { e.refresh() })
	e.compression = widget.NewCheck(d.t("Compresser avant chiffrement", "Compress before encryption"), func(bool) { e.refresh() })
	e.split = widget.NewSelect([]string{d.t("Un seul fichier", "One file"), "1 GiB", "4 GiB"}, func(string) { e.refresh() })
	e.split.Selected = d.t("Un seul fichier", "One file")
	e.recovery = widget.NewCheck(d.t("Correction d’erreurs (~6 % de données en plus)", "Error correction (~6% more data)"), func(enabled bool) {
		if enabled && e.splitSize() == 0 {
			e.split.SetSelected("1 GiB")
		}
		e.refresh()
	})
	e.archiveOptions = widget.NewAccordion(widget.NewAccordionItem(d.t("Options d’archive", "Archive options"), container.NewVBox(
		e.randomName, e.padding, e.compression,
		container.NewBorder(nil, nil, widget.NewLabel(d.t("Parties", "Parts")), nil, e.split),
		e.recovery,
	)))
	e.parano = widget.NewCheck(d.t("Mode Parano", "Parano mode"), func(enabled bool) {
		if enabled == (e.mode == vault.ModeParano) {
			return
		}
		if enabled {
			e.setProtectionMode(vault.ModeParano)
		} else if e.mode == vault.ModeParano {
			e.setStandardMode()
		}
	})
	e.ultra = widget.NewCheck(d.t("Mode Ultra Parano", "Ultra Parano mode"), func(enabled bool) {
		if enabled == (e.mode == vault.ModeUltraParano) {
			return
		}
		if enabled {
			e.setProtectionMode(vault.ModeUltraParano)
		} else if e.mode == vault.ModeUltraParano {
			e.setStandardMode()
		}
	})
	keyRow := container.NewBorder(nil, nil, nil, e.chooseKey, e.keyState)
	recoveryRow := container.NewBorder(nil, nil, nil, e.chooseRecovery, e.recoveryState)
	paranoRow := container.NewBorder(nil, nil, e.parano, nil, wrappingLabel(d.t("Ajoute une couche de chiffrement au coffre.", "Adds an encryption layer to the vault.")))
	ultraRow := container.NewBorder(nil, nil, e.ultra, nil, wrappingLabel(d.t("Trois familles de chiffrement en cascade.", "Three cipher families in a cascade.")))
	e.keyControls = container.NewVBox(keyRow, recoveryRow)
	e.modeControls = container.NewVBox(paranoRow, ultraRow)
	e.keyFileState = pathLabel("")
	e.chooseKeyFile = widget.NewButton(d.t("Choisir", "Choose"), func() {
		d.pickFile(d.t("Choisir un fichier-clé", "Choose a keyfile"), func(path string) {
			e.keyFile = path
			e.refresh()
		})
	})
	e.createKeyFile = widget.NewButton(d.t("Créer", "Create"), func() { d.showKeyFileDialog() })
	e.clearKeyFile = widget.NewButton(d.t("Retirer", "Remove"), func() {
		e.keyFile = ""
		e.refresh()
	})
	e.keyFileBox = container.NewBorder(nil, nil, widget.NewLabel(d.t("Fichier-clé optionnel", "Optional keyfile")), container.NewHBox(e.chooseKeyFile, e.createKeyFile, e.clearKeyFile), e.keyFileState)

	e.output = newOutputPicker(d, d.t("Nom du coffre", "Vault name"), d.t("Coffre", "Vault"), e.refresh)
	e.outputState = pathLabel("")
	e.changeOutput = widget.NewButton(d.t("Modifier", "Edit"), e.showDestinationDialog)
	outputRow := container.NewBorder(nil, nil, nil, e.changeOutput, e.outputState)
	archiveNote := wrappingLabel(d.t(
		"Archive automatique : fichiers, dossiers et binaires sont réunis dans un seul coffre.",
		"Automatic archive: files, folders and binaries are combined in one vault.",
	))
	e.content = vaultCard("", workspaceInset(8, 8, 8, 8, container.NewVBox(protectionRow, e.keyControls, e.keyFileBox, e.modeControls, e.archiveOptions, archiveNote, widget.NewSeparator(), outputRow)))

	e.submit = widget.NewButton(d.t("Chiffrer", "Encrypt"), e.submitEncrypt)
	e.submit.Importance = widget.HighImportance
	e.actionHint = wrappingLabel("")
	e.action = container.NewBorder(nil, nil, nil, e.submit, e.actionHint)
	e.setProtectionMode(vault.ModeHybrid)
	return e
}

func (e *encryptView) setProtectionMode(mode vault.Mode) {
	d := e.desktop
	previousMode, previousPassphrase := e.mode, e.passphraseOnly
	switch mode {
	case vault.ModePassphrase:
		e.passphraseOnly = true
	case vault.ModeHybrid:
		e.passphraseOnly = false
	case vault.ModeParano, vault.ModeUltraParano:
		// Keep the selected credential type while changing the cascade.
	default:
		mode = vault.ModeHybrid
		e.passphraseOnly = false
	}
	label := d.t("Clé post-quantique", "Post-quantum key")
	if e.passphraseOnly {
		label = d.t("Phrase secrète", "Passphrase")
	}
	if previousMode != mode || previousPassphrase != e.passphraseOnly {
		e.paranoPhrase = ""
	}
	e.mode = mode
	if e.protection.Selected != label {
		e.protection.SetSelected(label)
	}
	e.parano.SetChecked(mode == vault.ModeParano)
	e.ultra.SetChecked(mode == vault.ModeUltraParano)
	e.refresh()
}

func (e *encryptView) setCredentialMode(passphraseOnly bool) {
	if e.passphraseOnly == passphraseOnly {
		return
	}
	e.passphraseOnly = passphraseOnly
	if e.mode == vault.ModeHybrid || e.mode == vault.ModePassphrase {
		e.setStandardMode()
		return
	}
	e.paranoPhrase = ""
	e.setProtectionMode(e.mode)
}

func (e *encryptView) setStandardMode() {
	if e.passphraseOnly {
		e.setProtectionMode(vault.ModePassphrase)
	} else {
		e.setProtectionMode(vault.ModeHybrid)
	}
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
	e.outputCustomized = false
	if e.randomName.Checked {
		// Keep the option for the next selection, without reusing a vault name.
		e.output.name.SetText(rand.Text())
	}
	e.refreshSources()
	e.refresh()
}

func (e *encryptView) refreshSources() {
	d := e.desktop
	e.list.RemoveAll()
	e.removeButtons = nil
	setVisible(e.selection, len(e.sources) != 0)
	if !e.outputCustomized {
		name := d.t("Coffre", "Vault")
		if len(e.sources) == 1 {
			name = filepath.Base(e.sources[0])
		} else if len(e.sources) > 1 {
			name = "Archive"
		}
		if _, err := validOutputName(name, ""); err != nil {
			name = d.t("Coffre", "Vault")
		}
		if e.randomName.Checked {
			e.ordinaryName = name
		} else {
			e.output.name.SetText(name)
		}
		e.output.directory = ""
		e.output.location.SetText(d.t("Aucun dossier choisi", "No folder selected"))
		if len(e.sources) != 0 {
			e.output.directory = filepath.Dir(e.sources[0])
			e.output.location.SetText(e.output.directory)
		}
	}
	if len(e.sources) == 0 {
		e.sourceCount.SetText("")
		return
	}
	count := d.t("1 élément sélectionné", "1 item selected")
	if len(e.sources) > 1 {
		count = fmt.Sprintf(d.t("%d éléments sélectionnés", "%d items selected"), len(e.sources))
	}
	e.sourceCount.SetText(count)
	for index, path := range e.sources {
		icon, kind := theme.FileIcon(), d.t("Fichier", "File")
		if e.directories[path] {
			icon, kind = theme.FolderIcon(), d.t("Dossier", "Folder")
		}
		label := pathLabel(filepath.Base(path) + "  ·  " + kind)
		remove := widget.NewButton(d.t("Retirer", "Remove"), func() {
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
	if recipient == e.recoveryRecipient {
		return errors.New(e.desktop.t("La clé principale doit être différente de la clé de secours.", "The primary key must differ from the recovery key."))
	}
	if e.recipient != recipient {
		e.paranoPhrase = ""
	}
	e.recipient, e.fingerprint = recipient, fingerprint
	e.refresh()
	return nil
}

func (e *encryptView) showRecipientDialog() {
	e.showRecipientEditor(false)
}

func (e *encryptView) showRecoveryDialog() {
	e.showRecipientEditor(true)
}

func (e *encryptView) setRecoveryRecipient(recipient string) error {
	if recipient == "" {
		e.recoveryRecipient, e.recoveryFingerprint = "", ""
		e.paranoPhrase = ""
		e.refresh()
		return nil
	}
	recipient = strings.TrimSpace(recipient)
	fingerprint, err := vault.RecipientFingerprint(recipient)
	if err != nil {
		return err
	}
	if recipient == e.recipient {
		return errors.New(e.desktop.t("La clé de secours doit être différente de la clé principale.", "The recovery key must differ from the primary key."))
	}
	e.recoveryRecipient, e.recoveryFingerprint = recipient, fingerprint
	e.paranoPhrase = ""
	e.refresh()
	return nil
}

func (e *encryptView) showRecipientEditor(recovery bool) {
	d := e.desktop
	if d.job != nil {
		return
	}
	entry := widget.NewEntry()
	entry.SetPlaceHolder("age1pq1…")
	if recovery {
		entry.SetText(e.recoveryRecipient)
	} else {
		entry.SetText(e.recipient)
	}
	fingerprint := wrappingLabel("")
	useKey := widget.NewButton(d.t("Utiliser cette clé", "Use this key"), nil)
	useKey.Importance = widget.HighImportance
	update := func(value string) {
		mark, err := vault.RecipientFingerprint(strings.TrimSpace(value))
		if recovery && strings.TrimSpace(value) == e.recipient {
			err = errors.New("duplicate recipient")
		}
		setEnabled(err == nil, useKey)
		switch {
		case value == "":
			fingerprint.SetText("")
		case err != nil:
			fingerprint.SetText(d.t("Clé publique post-quantique invalide.", "Invalid post-quantum public key."))
		default:
			fingerprint.SetText(d.t("Empreinte de la clé : ", "Key fingerprint: ") + mark)
		}
	}
	entry.OnChanged = update
	update(entry.Text)
	importKey := widget.NewButton(d.t("Importer un fichier", "Import a file"), func() { e.pickRecipient(entry.SetText) })
	createKey := widget.NewButton(d.t("Créer une clé", "Create a key"), nil)
	label := d.t("Clé publique du destinataire", "Recipient’s public key")
	if recovery {
		label = d.t("Clé publique de secours", "Recovery public key")
	}
	var popup *dialog.CustomDialog
	box := container.NewVBox(
		field(label, entry),
		fingerprint,
		wrappingLabel(d.t("Comparez cette empreinte avec le destinataire par un autre canal fiable.",
			"Compare this fingerprint with the recipient through another trusted channel.")),
		container.NewHBox(importKey, createKey),
		container.NewHBox(useKey),
	)
	if recovery {
		remove := widget.NewButton(d.t("Retirer la clé de secours", "Remove recovery key"), nil)
		box.Add(remove)
		remove.OnTapped = func() {
			_ = e.setRecoveryRecipient("")
			popup.Hide()
		}
	}
	title := d.t("Choisir une clé", "Choose a key")
	if recovery {
		title = d.t("Clé de secours", "Recovery key")
	}
	popup = dialog.NewCustom(title, d.t("Fermer", "Close"), box, d.window)
	createKey.OnTapped = func() {
		popup.Hide()
		if recovery {
			d.showRecoveryKeyDialog()
		} else {
			d.showKeyDialog()
		}
	}
	useKey.OnTapped = func() {
		var err error
		if recovery {
			err = e.setRecoveryRecipient(entry.Text)
		} else {
			err = e.setRecipient(entry.Text)
		}
		if err != nil {
			d.showError(err)
			return
		}
		popup.Hide()
	}
	popup.Resize(fyne.NewSize(550, 310))
	popup.Show()
	d.window.Canvas().Focus(entry)
}

func (e *encryptView) pickRecipient(selected func(string)) {
	d := e.desktop
	d.pickFile(d.t("Importer une clé publique", "Import a public key"), func(path string) {
		file, err := os.Open(path)
		if err != nil {
			d.showError(err)
			return
		}
		const maxSize = 16 * 1024
		key, readErr := io.ReadAll(io.LimitReader(file, maxSize+1))
		if err := errors.Join(readErr, file.Close()); err != nil {
			d.showError(err)
			return
		}
		if len(key) > maxSize {
			d.showError(errors.New(d.t("Le fichier de clé publique est trop volumineux.", "The public key file is too large.")))
			return
		}
		recipient := strings.TrimSpace(string(key))
		if _, err := vault.RecipientFingerprint(recipient); err != nil {
			d.showError(errors.New(d.t("Le fichier ne contient pas une clé publique post-quantique valide.", "The file does not contain a valid post-quantum public key.")))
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
	confirm := widget.NewButton(d.t("Utiliser cette destination", "Use this destination"), nil)
	confirm.Importance = widget.HighImportance
	validate := func() {
		_, err := draft.finalPath()
		setEnabled(err == nil, confirm)
	}
	draft = newOutputPicker(d, d.t("Nom du coffre", "Vault name"), e.output.name.Text, validate)
	draft.directory = e.output.directory
	draft.location.SetText(e.output.location.Text)
	draft.suffix.SetText(e.output.suffix.Text)
	popup := dialog.NewCustom(d.t("Destination du coffre", "Vault destination"), d.t("Fermer", "Close"),
		container.NewVBox(draft.content, container.NewHBox(confirm)), d.window)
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
	name := strings.TrimSuffix(filepath.Base(path), e.output.suffix.Text)
	if e.randomName.Checked && name != e.output.name.Text {
		// Changing just the folder keeps the random name, typing a name overrides it.
		e.randomName.SetChecked(false)
	}
	e.outputCustomized = true
	e.output.directory = filepath.Dir(path)
	e.output.location.SetText(e.output.directory)
	e.output.name.SetText(name)
	e.refresh()
}

func (e *encryptView) restoreRandomName(previous *encryptView) {
	if !previous.randomName.Checked {
		return
	}
	e.randomName.SetChecked(true)
	e.output.name.SetText(previous.output.name.Text)
	if previous.outputCustomized {
		e.ordinaryName = previous.ordinaryName
	}
}

func (e *encryptView) splitSize() int64 {
	switch e.split.Selected {
	case "1 GiB":
		return 1 << 30
	case "4 GiB":
		return 4 << 30
	default:
		return 0
	}
}

func (e *encryptView) refresh() {
	d := e.desktop
	busy := d.job != nil
	keyMode := !e.passphraseOnly
	setVisible(e.keyControls, keyMode)
	setVisible(e.keyFileBox, !keyMode)
	setEnabled(!busy, e.protection, e.changeOutput)
	setEnabled(!busy, e.chooseKeyFile, e.createKeyFile, e.clearKeyFile)
	setEnabled(!busy && e.keyFile != "", e.clearKeyFile)
	if e.keyFile == "" {
		e.keyFileState.SetText(d.t("Aucun fichier-clé", "No keyfile"))
	} else {
		e.keyFileState.SetText(filepath.Base(e.keyFile))
	}
	setEnabled(!busy, e.randomName, e.padding, e.compression, e.split, e.recovery)
	if e.splitSize() == 0 && e.recovery.Checked {
		e.recovery.SetChecked(false)
	}
	setEnabled(!busy && keyMode, e.chooseKey, e.chooseRecovery)
	setEnabled(!busy, e.parano, e.ultra)
	setEnabled(!busy, e.removeButtons...)
	if e.recipient == "" {
		e.keyState.SetText(d.t("Aucune clé publique sélectionnée", "No public key selected"))
		e.chooseKey.SetText(d.t("Choisir une clé", "Choose a key"))
	} else {
		e.keyState.SetText(d.t("Empreinte de la clé · ", "Key fingerprint · ") + e.fingerprint)
		e.chooseKey.SetText(d.t("Changer la clé", "Change key"))
	}
	if e.recoveryRecipient == "" {
		e.recoveryState.SetText("")
		e.chooseRecovery.SetText(d.t("Ajouter une clé de secours", "Add a recovery key"))
	} else {
		e.recoveryState.SetText(d.t("Secours · ", "Recovery · ") + e.recoveryFingerprint)
		e.chooseRecovery.SetText(d.t("Changer la clé de secours", "Change recovery key"))
	}

	suffix := ".tar.age"
	if e.mode == vault.ModeParano {
		suffix = ".tar.age.pgp"
	} else if e.mode == vault.ModeUltraParano {
		suffix = ".tar.age.pgp.ascon"
	}
	if e.splitSize() != 0 {
		suffix += ".kvparts"
	}
	e.output.suffix.SetText(suffix)
	path, outputErr := e.output.finalPath()
	if outputErr == nil {
		e.outputState.SetText(filepath.Base(path) + "  —  " + filepath.Dir(path))
	} else {
		e.outputState.SetText(d.t("Aucune destination choisie", "No destination selected"))
	}

	var invalid string
	switch {
	case len(e.sources) == 0:
		invalid = d.t("Ajoutez au moins un fichier ou un dossier.", "Add at least one file or folder.")
	case keyMode && e.recipient == "":
		invalid = d.t("Choisissez la clé publique du destinataire.", "Choose the recipient’s public key.")
	case outputErr != nil:
		invalid = d.errorText(outputErr)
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
		PadSize:     e.padding.Checked,
		Compress:    e.compression.Checked,
		SplitSize:   e.splitSize(),
		Recovery:    e.recovery.Checked,
	}
	if e.passphraseOnly {
		req.KeyFile = e.keyFile
		e.confirmPassphrase(req)
		return
	}
	req.Recipient = e.recipient
	if e.recoveryRecipient != "" {
		req.Recipients = []string{e.recoveryRecipient}
	}
	if e.mode == vault.ModeParano || e.mode == vault.ModeUltraParano {
		e.confirmParano(req)
		return
	}
	e.run(req)
}

func (e *encryptView) confirmPassphrase(req vault.EncryptRequest) {
	d := e.desktop
	phrase := widget.NewPasswordEntry()
	confirm := widget.NewPasswordEntry()
	saved := widget.NewCheck(d.t("J’ai sauvegardé cette phrase", "I have saved this passphrase"), nil)
	start := widget.NewButton(d.t("Chiffrer", "Encrypt"), nil)
	start.Importance = widget.HighImportance
	copyNotice := wrappingLabel(d.clipboardNotice())
	copyNotice.Hide()
	copyPhrase := widget.NewButton(d.t("Copier", "Copy"), func() {
		d.copySecret(phrase.Text)
		copyNotice.Show()
	})
	wordCount := widget.NewSelect([]string{"8", "10", "12", "16", "24"}, nil)
	wordCount.SetSelected("10")
	generate := widget.NewButton(d.t("Générer une phrase", "Generate a passphrase"), func() {
		count, _ := strconv.Atoi(wordCount.Selected)
		value, err := vault.GeneratePassphraseWords(count)
		if err != nil {
			d.showError(err)
			return
		}
		phrase.SetText(value)
		confirm.SetText(value)
	})
	matches := func() bool {
		return strings.TrimSpace(phrase.Text) != "" && phrase.Text == confirm.Text && saved.Checked
	}
	validate := func(string) {
		setEnabled(matches(), start)
		setEnabled(strings.TrimSpace(phrase.Text) != "", copyPhrase)
	}
	phrase.OnChanged = func(value string) {
		copyNotice.Hide()
		saved.SetChecked(false)
		validate(value)
	}
	confirm.OnChanged = validate
	saved.OnChanged = func(bool) { validate(phrase.Text) }
	validate("")

	note := d.t("Ce mode repose sur votre phrase, sans clé publique post-quantique. Préférez la phrase générée : une phrase personnelle courte ou réutilisée peut être devinée malgré scrypt.",
		"This mode relies on your passphrase, without a post-quantum public key. Prefer the generated phrase: a short or reused personal phrase can be guessed despite scrypt.")
	if req.Mode == vault.ModeParano || req.Mode == vault.ModeUltraParano {
		note = d.t("La cascade utilise cette même phrase pour toutes ses couches, sans clé publique post-quantique. Elle ne renforce pas une phrase faible : préférez la phrase générée.",
			"The cascade uses this same passphrase for all its layers, without a post-quantum public key. It cannot strengthen a weak passphrase: prefer the generated phrase.")
	}
	box := container.NewVBox(
		wrappingLabel(note),
		field(d.t("Phrase secrète", "Passphrase"), container.NewBorder(nil, nil, nil, copyPhrase, phrase)),
		field(d.t("Confirmer la phrase", "Confirm passphrase"), confirm),
		copyNotice,
		saved,
		container.NewHBox(widget.NewLabel(d.t("Mots", "Words")), wordCount, generate, start),
	)
	popup := dialog.NewCustom(d.t("Phrase du coffre", "Vault passphrase"), d.t("Fermer", "Close"), box, d.window)
	popup.SetOnClosed(func() {
		phrase.OnChanged = nil
		confirm.OnChanged = nil
		phrase.SetText("")
		confirm.SetText("")
	})
	start.OnTapped = func() {
		if !matches() {
			return
		}
		request := req
		request.Passphrase = phrase.Text
		popup.Hide()
		e.run(request)
	}
	popup.Resize(fyne.NewSize(540, 335))
	popup.Show()
	generate.OnTapped()
	d.window.Canvas().Focus(phrase)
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
	copyPhrase := widget.NewButton(d.t("Copier", "Copy"), func() { d.copySecret(secret) })
	start := widget.NewButton(d.t("Chiffrer", "Encrypt"), nil)
	start.Importance = widget.HighImportance
	start.Disable()
	saved := widget.NewCheck(d.t("J’ai sauvegardé cette phrase séparément", "I’ve saved this passphrase separately"),
		func(checked bool) { setEnabled(checked, start) })
	box := container.NewVBox(
		wrappingLabel(d.t("Pour restaurer ce coffre, vous devrez présenter cette phrase et la clé privée du destinataire.",
			"Opening this vault requires the passphrase and the recipient’s private key.")),
		field(d.t("Phrase générée pour ce coffre", "Generated passphrase"), container.NewBorder(nil, nil, nil, copyPhrase, phrase)),
		wrappingLabel(d.clipboardNotice()),
		saved,
		container.NewHBox(start),
	)
	popup := dialog.NewCustom(d.t("Sauvegarder la phrase du coffre", "Save the vault passphrase"), d.t("Fermer", "Close"), box, d.window)
	popup.SetOnClosed(func() {
		e.paranoPhrase = ""
		secret = ""
		phrase.OnChanged = nil
		phrase.SetText("")
	})
	start.OnTapped = func() {
		request := req
		request.Passphrase = secret
		popup.Hide()
		e.run(request)
	}
	popup.Resize(fyne.NewSize(550, 265))
	popup.Show()
}

func (e *encryptView) run(req vault.EncryptRequest) {
	d := e.desktop
	d.start(encryptJob,
		d.t("Préparation du coffre…", "Preparing the vault…"),
		func(ctx context.Context, progress func(vault.Progress)) error {
			return vault.Encrypt(ctx, req, progress)
		},
		nil,
		d.t("Coffre créé. Vos sources sont toujours à leur emplacement.", "Vault created. The source files are still in place."),
		filepath.Dir(req.Destination),
		func() {
			req.Passphrase = ""
			e.paranoPhrase = ""
		},
	)
}
