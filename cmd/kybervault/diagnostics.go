package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

// Build a small, allowlisted report. Raw errors can contain arbitrary paths,
// archive entries and system messages. Never attempt to redact them in place.
type diagnostic struct {
	Version   string  `json:"version"`
	System    string  `json:"system"`
	Arch      string  `json:"architecture"`
	Operation jobKind `json:"operation"`
	Phase     string  `json:"phase"`
	Category  string  `json:"category"`
	Percent   *int    `json:"progress_percent,omitempty"`
}

func diagnosticFor(kind jobKind, p vault.Progress, err error) diagnostic {
	report := diagnostic{Version: displayVersion(Version), System: runtime.GOOS, Arch: runtime.GOARCH,
		Operation: otherJob, Phase: "unknown", Category: "other"}
	switch kind {
	case encryptJob, restoreJob, signJob, signingKeyJob, keyfileJob, identityJob:
		report.Operation = kind
	}
	switch p.Phase {
	case "prepare", "process", "recovery", "verify":
		report.Phase = p.Phase
	}
	if dataPhase(report.Phase) && p.Total > 0 {
		percent := progressPercent(p)
		report.Percent = &percent
	}
	switch {
	case errors.Is(err, vault.ErrInsufficientSpace):
		report.Category = "disk-space"
	case errors.Is(err, os.ErrPermission):
		report.Category = "permission-denied"
	case errors.Is(err, os.ErrExist):
		report.Category = "already-exists"
	case errors.Is(err, os.ErrNotExist):
		report.Category = "not-found"
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		report.Category = "unexpected-end"
	case errors.Is(err, io.ErrShortWrite):
		report.Category = "incomplete-write"
	case errors.Is(err, os.ErrDeadlineExceeded):
		report.Category = "timeout"
	case errors.Is(err, os.ErrInvalid):
		report.Category = "invalid-input"
	}
	return report
}

func (report diagnostic) text() string {
	// All fields are basic JSON scalars.
	data, _ := json.MarshalIndent(report, "", "  ")
	return string(data) + "\n"
}

func (report diagnostic) save(folder string) (string, error) {
	file, err := os.CreateTemp(folder, "KyberVault-diagnostic-*.json")
	if err != nil {
		return "", err
	}
	_, writeErr := io.WriteString(file, report.text())
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return "", err
	}
	return file.Name(), nil
}

func (d *desktop) showFailure(err error, report diagnostic) {
	details := wrappingLabel(d.errorText(err))
	scroll := container.NewVScroll(details)
	scroll.SetMinSize(fyne.NewSize(410, 88))
	popup := dialog.NewCustom(d.t("Opération impossible", "Operation failed"), d.t("Fermer", "Close"), scroll, d.window)
	popup.SetButtons([]fyne.CanvasObject{
		widget.NewButtonWithIcon(d.t("Diagnostic…", "Diagnostics…"), theme.DocumentIcon(), func() {
			d.showDiagnostic(report)
		}),
		widget.NewButton(d.t("Fermer", "Close"), popup.Hide),
	})
	popup.Resize(fyne.NewSize(510, 225))
	popup.Show()
}

func (d *desktop) showDiagnostic(report diagnostic) {
	preview := widget.NewLabelWithStyle(report.text(), fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	body := container.NewVBox(wrappingLabel(d.t(
		"Voici le rapport complet. Il exclut les noms, chemins, clés, phrases et messages d’erreur. Rien n’est envoyé.",
		"This is the complete report. It excludes names, paths, keys, passphrases and error messages. Nothing is sent.")),
		preview)
	popup := dialog.NewCustomConfirm(d.t("Diagnostic local", "Local diagnostics"), d.t("Exporter…", "Export…"), d.t("Retour", "Back"), body, func(save bool) {
		if save {
			d.pickFolder(d.t("Enregistrer le diagnostic", "Save diagnostic report"), func(folder string) {
				path, err := report.save(folder)
				if err != nil {
					dialog.ShowInformation(d.t("Échec de l’export", "Export failed"), d.errorText(err), d.window)
					return
				}
				dialog.ShowInformation(d.t("Diagnostic enregistré", "Diagnostic saved"), path, d.window)
			})
		}
	}, d.window)
	popup.Resize(fyne.NewSize(500, 385))
	popup.Show()
}
