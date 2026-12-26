package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/vault"
)

type restoreView struct {
	desktop         *desktop
	selection       fyne.CanvasObject
	content         fyne.CanvasObject
	action          fyne.CanvasObject
	archive         string
	archiveLabel    *widget.Label
	removeArchive   *widget.Button
	mode            vault.Mode
	requiresKeyFile bool
	keyFile         string
	keyFileBox      *fyne.Container
	keyFileLabel    *widget.Label
	keyFileButton   *widget.Button
	keyFileClear    *widget.Button
	passphrase      *widget.Entry
	passphraseBox   *fyne.Container
	key             string
	keyLabel        *widget.Label
	keyButton       *widget.Button
	keyClear        *widget.Button
	keyHint         *widget.Label
	keyPassphrase   *widget.Entry
	keyPassBox      *fyne.Container
	keyBox          *fyne.Container
	hasSignature    bool
	signingPublic   string
	signingBox      *fyne.Container
	signingLabel    *widget.Label
	signingButton   *widget.Button
	signingConfirm  *widget.Check
	unsignedConfirm *widget.Check
	destination     *fyne.Container
	output          *outputPicker
	outputSummary   *widget.Label
	outputToggle    *widget.Button
	outputExpanded  bool
	submit          *widget.Button
	actionHint      *widget.Label
}

func newRestoreView(d *desktop) *restoreView {
	r := &restoreView{desktop: d}
	r.archiveLabel = pathLabel("")
	r.removeArchive = widget.NewButton(d.t("Retirer", "Remove"), func() { d.clearSelection() })
	r.selection = container.NewBorder(nil, nil, widget.NewIcon(theme.FileIcon()), r.removeArchive, r.archiveLabel)

	r.passphrase = widget.NewPasswordEntry()
	r.passphrase.OnChanged = func(string) { r.refresh() }
	r.passphraseBox = field(d.t("Phrase du coffre", "Vault passphrase"), r.passphrase)
	r.keyFileLabel = pathLabel(d.t("Fichier-clé requis", "Keyfile required"))
	r.keyFileButton = widget.NewButton(d.t("Choisir le fichier-clé", "Choose keyfile"), func() {
		d.pickFile(d.t("Choisir le fichier-clé du coffre", "Choose the vault keyfile"), func(path string) {
			r.keyFile = path
			r.keyFileLabel.SetText(filepath.Base(path))
			r.refresh()
		})
	})
	r.keyFileClear = widget.NewButton(d.t("Retirer", "Remove"), func() {
		r.keyFile = ""
		r.keyFileLabel.SetText(d.t("Fichier-clé requis", "Keyfile required"))
		r.refresh()
	})
	r.keyFileBox = field(d.t("Second facteur", "Second factor"), container.NewBorder(nil, nil, nil, container.NewHBox(r.keyFileButton, r.keyFileClear), r.keyFileLabel))
	r.keyLabel = pathLabel(d.t("Clé privée", "Private key"))
	r.keyButton = widget.NewButton(d.t("Choisir la clé", "Choose key"), r.chooseKey)
	r.keyClear = widget.NewButton(d.t("Retirer la clé", "Remove key"), func() {
		r.key = ""
		resetSecretEntry(r.keyPassphrase)
		r.updateKeyLabel()
		r.refresh()
	})
	r.keyHint = wrappingLabel(d.t("Si ce coffre Parano ou Ultra Parano a été créé avec une clé post-quantique, sélectionnez sa clé privée. Sinon, laissez ce champ vide.",
		"If this Parano or Ultra Parano vault was created with a post-quantum key, select its private key. Otherwise leave this field empty."))
	r.keyPassphrase = widget.NewPasswordEntry()
	r.keyPassphrase.OnChanged = func(string) { r.refresh() }
	r.keyPassBox = field(d.t("Phrase de la clé privée", "Private key passphrase"), r.keyPassphrase)
	r.keyBox = container.NewVBox(
		r.keyHint,
		container.NewBorder(nil, nil, nil, container.NewHBox(r.keyButton, r.keyClear), r.keyLabel),
		r.keyPassBox,
	)
	r.signingLabel = wrappingLabel(d.t("Coffre signé · choisissez la clé publique du signataire", "Signed vault · choose the signer's public key"))
	r.signingButton = widget.NewButton(d.t("Choisir la clé du signataire", "Choose signer key"), r.chooseSigningKey)
	r.signingConfirm = widget.NewCheck(d.t("J’ai vérifié l’empreinte du signataire par un autre canal", "I verified the signer fingerprint through another channel"), func(bool) { r.refresh() })
	r.unsignedConfirm = widget.NewCheck(d.t("Je n’attends pas de signature pour ce coffre", "I do not expect a signature for this vault"), func(bool) { r.refresh() })
	r.signingBox = container.NewVBox(r.signingLabel, r.signingButton, r.signingConfirm, r.unsignedConfirm)
	r.output = newOutputPicker(d, d.t("Nom du nouveau dossier", "New folder name"), r.restoreFolderName(""), r.refresh)
	r.outputSummary = pathLabel("")
	r.outputToggle = widget.NewButton(d.t("Modifier", "Change"), func() {
		r.outputExpanded = !r.outputExpanded
		r.refresh()
	})
	r.destination = field(d.t("Destination", "Destination"), container.NewVBox(
		container.NewBorder(nil, nil, widget.NewIcon(theme.FolderIcon()), r.outputToggle, r.outputSummary),
		r.output.content,
	))
	r.submit = widget.NewButton(d.t("Déchiffrer", "Decrypt"), r.submitRestore)
	r.submit.Importance = widget.HighImportance
	r.actionHint = wrappingLabel("")
	r.action = container.NewBorder(nil, nil, nil, r.submit, r.actionHint)
	r.content = vaultCard("", workspaceInset(8, 8, 8, 8, container.NewVBox(r.passphraseBox, r.keyFileBox, r.keyBox, r.signingBox, r.destination)))
	r.refresh()
	return r
}

func (r *restoreView) useArchive(path string, mode vault.Mode) {
	switch mode {
	case vault.ModePassphrase, vault.ModeHybrid, vault.ModeParano, vault.ModeUltraParano:
	default:
		r.desktop.showError(l10n.NewError("La protection de ce coffre n’est pas reconnue.", "The vault’s protection mode is unrecognized."))
		return
	}
	signed, err := vault.HasSignature(path)
	if err != nil {
		r.desktop.showError(err)
		return
	}
	requiresKeyFile, err := vault.RequiresKeyFile(path)
	if err != nil && !os.IsNotExist(err) {
		r.desktop.showError(err)
		return
	}
	if path == r.archive && mode == r.mode && signed == r.hasSignature && requiresKeyFile == r.requiresKeyFile {
		return
	}
	r.clearArchive()
	r.archive, r.mode = path, mode
	r.hasSignature = signed
	r.requiresKeyFile = requiresKeyFile
	if !signed {
		r.signingLabel.SetText(r.desktop.t("Aucune signature .sig trouvée. Si vous en attendiez une, ne déchiffrez pas ce coffre.",
			"No .sig signature found. If you expected one, do not decrypt this vault."))
	}
	r.archiveLabel.SetText(filepath.Base(path))
	r.output.directory = filepath.Dir(path)
	r.output.location.SetText(r.output.directory)
	r.output.name.SetText(r.restoreFolderName(filepath.Base(path)))
	r.refresh()
}

func (r *restoreView) clearArchive() {
	r.archive, r.mode = "", ""
	r.hasSignature, r.signingPublic = false, ""
	r.requiresKeyFile, r.keyFile = false, ""
	r.keyFileLabel.SetText(r.desktop.t("Fichier-clé requis", "Keyfile required"))
	r.signingConfirm.SetChecked(false)
	r.unsignedConfirm.SetChecked(false)
	r.signingLabel.SetText(r.desktop.t("Coffre signé · choisissez la clé publique du signataire", "Signed vault · choose the signer's public key"))
	r.archiveLabel.SetText("")
	r.key = ""
	r.keyLabel.SetText(r.desktop.t("Clé privée", "Private key"))
	resetSecretEntry(r.passphrase)
	resetSecretEntry(r.keyPassphrase)
	r.outputExpanded = false
	r.output.directory = ""
	r.output.location.SetText(r.desktop.t("Aucun dossier choisi", "No folder selected"))
	r.output.name.SetText(r.restoreFolderName(""))
	r.refresh()
}

func (r *restoreView) restoreFolderName(name string) string {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".kvparts") {
		name = name[:len(name)-len(".kvparts")]
		lower = strings.ToLower(name)
	}
	for _, suffix := range []string{".tar.age.pgp.ascon", ".tar.age.pgp", ".tar.age", ".age.pgp.ascon", ".age.pgp", ".age", ".pgp"} {
		if strings.HasSuffix(lower, suffix) {
			name = name[:len(name)-len(suffix)]
			break
		}
	}
	name = strings.TrimSpace(name)
	suggestion := name + r.desktop.t(" restauré", " restored")
	if name != "" && len(suggestion) <= 255 && utf8.ValidString(suggestion) {
		if _, err := validOutputName(suggestion, ""); err == nil {
			return suggestion
		}
	}
	return r.desktop.t("Restauration", "Restored files")
}

func resetSecretEntry(entry *widget.Entry) {
	entry.Password = true
	entry.SetText("")
	entry.Refresh()
}

func (r *restoreView) chooseKey() {
	if r.desktop.job != nil {
		return
	}
	archive := r.archive
	r.desktop.pickFile(r.desktop.t("Choisir une sauvegarde de clé privée", "Choose a private key backup"), func(path string) {
		if r.archive != archive || r.desktop.job != nil {
			return
		}
		if path != r.key {
			resetSecretEntry(r.keyPassphrase)
		}
		r.key = path
		r.updateKeyLabel()
		r.refresh()
	})
}

func (r *restoreView) chooseSigningKey() {
	if r.desktop.job != nil {
		return
	}
	archive := r.archive
	r.desktop.pickFile(r.desktop.t("Choisir la clé publique du signataire", "Choose the signer's public key"), func(path string) {
		if r.archive != archive || r.desktop.job != nil {
			return
		}
		file, err := os.Open(path)
		if err != nil {
			r.desktop.showError(err)
			return
		}
		key, readErr := io.ReadAll(io.LimitReader(file, 8193))
		if err := errors.Join(readErr, file.Close()); err != nil {
			r.desktop.showError(err)
			return
		}
		if len(key) > 8192 {
			r.desktop.showError(errors.New(r.desktop.t("Clé publique trop volumineuse.", "Public key is too large.")))
			return
		}
		fingerprint, err := vault.SigningPublicFingerprint(string(key))
		if err != nil {
			r.desktop.showError(err)
			return
		}
		r.signingPublic = strings.TrimSpace(string(key))
		r.signingConfirm.SetChecked(false)
		r.signingLabel.SetText(r.desktop.t("Empreinte du signataire · ", "Signer fingerprint · ") + fingerprint)
		r.refresh()
	})
}

func (r *restoreView) updateKeyLabel() {
	label := r.desktop.t("Clé privée", "Private key")
	if r.key != "" {
		label += " · " + filepath.Base(r.key)
	}
	r.keyLabel.SetText(label)
}

func (r *restoreView) refresh() {
	busy := r.desktop.job != nil
	setEnabled(!busy, r.removeArchive, r.passphrase, r.keyFileButton, r.keyFileClear, r.keyButton, r.keyClear, r.keyPassphrase, r.signingButton, r.signingConfirm, r.unsignedConfirm, r.outputToggle)
	r.output.setEnabled(!busy)
	needsPassphrase := r.mode == vault.ModePassphrase || r.mode == vault.ModeParano || r.mode == vault.ModeUltraParano
	needsKey := r.mode == vault.ModeHybrid
	optionalKey := r.mode == vault.ModeParano || r.mode == vault.ModeUltraParano
	setVisible(r.selection, r.archive != "")
	setVisible(r.passphraseBox, needsPassphrase)
	setVisible(r.keyFileBox, r.requiresKeyFile)
	setVisible(r.keyFileClear, r.keyFile != "")
	setVisible(r.keyBox, needsKey || optionalKey)
	setVisible(r.keyHint, optionalKey)
	setVisible(r.keyClear, r.key != "")
	setVisible(r.keyPassBox, (needsKey || optionalKey) && r.key != "")
	setVisible(r.signingBox, r.archive != "")
	setVisible(r.signingButton, r.hasSignature)
	setVisible(r.signingConfirm, r.hasSignature)
	setVisible(r.unsignedConfirm, r.archive != "" && !r.hasSignature)
	setVisible(r.destination, r.archive != "")
	setVisible(r.output.content, r.outputExpanded)
	if r.outputExpanded {
		r.outputToggle.SetText(r.desktop.t("Masquer", "Hide"))
	} else {
		r.outputToggle.SetText(r.desktop.t("Modifier", "Change"))
	}
	path, outputErr := r.output.finalPath()
	if outputErr == nil {
		r.outputSummary.SetText(filepath.Base(path) + "  ·  " + filepath.Dir(path))
	} else {
		r.outputSummary.SetText(r.desktop.t("Destination à définir", "Choose a destination"))
	}
	var invalid string
	switch {
	case r.archive == "":
		invalid = r.desktop.t("Choisissez un coffre.", "Choose a vault.")
	case needsPassphrase && r.passphrase.Text == "":
		invalid = r.desktop.t("Saisissez la phrase du coffre.", "Enter the vault passphrase.")
	case r.requiresKeyFile && r.keyFile == "":
		invalid = r.desktop.t("Sélectionnez le fichier-clé du coffre.", "Choose the vault keyfile.")
	case (needsKey && r.key == "") || (r.key != "" && r.keyPassphrase.Text == ""):
		invalid = r.desktop.t("Sélectionnez la sauvegarde de clé et saisissez sa phrase.", "Select the key backup and enter its passphrase.")
	case r.hasSignature && (r.signingPublic == "" || !r.signingConfirm.Checked):
		invalid = r.desktop.t("Vérifiez la clé publique du signataire.", "Verify the signer's public key.")
	case r.signingPublic != "" && !r.hasSignature:
		invalid = r.desktop.t("La signature attendue est absente.", "The required signature is missing.")
	case !r.hasSignature && !r.unsignedConfirm.Checked:
		invalid = r.desktop.t("Confirmez qu’aucune signature n’est attendue.", "Confirm that no signature is expected.")
	case outputErr != nil:
		invalid = r.desktop.errorText(outputErr)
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
	if r.signingPublic != "" {
		req.SignaturePublicKey = r.signingPublic
	}
	if r.mode == vault.ModePassphrase || r.mode == vault.ModeParano || r.mode == vault.ModeUltraParano {
		req.Passphrase = r.passphrase.Text
	}
	if r.requiresKeyFile {
		req.KeyFile = r.keyFile
	}
	if r.key != "" {
		req.IdentityFile = r.key
		req.IdentityPassphrase = r.keyPassphrase.Text
	}
	r.desktop.start(restoreJob,
		r.desktop.t("Ouverture du coffre…", "Opening the vault…"),
		func(ctx context.Context, progress func(vault.Progress)) error {
			return vault.Decrypt(ctx, req, progress)
		},
		nil,
		r.desktop.t("Le coffre a été restauré dans le nouveau dossier.", "The vault was restored to the new folder."),
		path,
		func() {
			req.Passphrase = ""
			req.IdentityPassphrase = ""
			resetSecretEntry(r.passphrase)
			resetSecretEntry(r.keyPassphrase)
		},
	)
}
