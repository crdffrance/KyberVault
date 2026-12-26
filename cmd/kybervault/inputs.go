package main

import (
	"errors"
	"image/color"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/l10n"
)

func wrappingLabel(text string) *widget.Label {
	label := widget.NewLabel(text)
	label.Wrapping = fyne.TextWrapWord
	return label
}

func pathLabel(text string) *widget.Label {
	label := widget.NewLabel(text)
	label.Truncation = fyne.TextTruncateEllipsis
	return label
}

func field(label string, control fyne.CanvasObject) *fyne.Container {
	title := widget.NewLabelWithStyle(label, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	return container.NewVBox(title, control)
}

func vaultCard(title string, content fyne.CanvasObject) fyne.CanvasObject {
	card := widget.NewCard(title, "", content)
	appearance := panelTheme{Theme: fyne.CurrentApp().Settings().Theme()}
	return container.NewThemeOverride(card, appearance)
}

type panelTheme struct {
	fyne.Theme
}

func (t panelTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		name = theme.ColorNameOverlayBackground
	case theme.ColorNameInputBackground:
		name = theme.ColorNameBackground
	}
	return t.Theme.Color(name, variant)
}

type toggler interface {
	Enable()
	Disable()
}

func setEnabled(enabled bool, controls ...toggler) {
	for _, control := range controls {
		if enabled {
			control.Enable()
		} else {
			control.Disable()
		}
	}
}

func setVisible(object fyne.CanvasObject, visible bool) {
	if visible && !object.Visible() {
		object.Show()
	} else if !visible && object.Visible() {
		object.Hide()
	}
}

func localPath(uri fyne.URI) (string, error) {
	if uri == nil || uri.Scheme() != "file" || uri.Authority() != "" && uri.Authority() != "localhost" {
		return "", l10n.NewError("Sélectionnez un fichier ou un dossier local.", "Choose a local file or folder.")
	}
	path := uri.Path()
	if runtime.GOOS == "windows" && len(path) >= 4 && path[0] == '/' && path[2] == ':' {
		path = path[1:]
	}
	path = filepath.FromSlash(path)
	if !filepath.IsAbs(path) {
		return "", l10n.NewError("Le chemin sélectionné est introuvable.", "The selected path could not be found.")
	}
	return filepath.Clean(path), nil
}

// Only offer regular files to Fyne's open dialog. It opens the selection
// before invoking our callback, so devices and pipes must not appear there.
type regularFileFilter struct{}

func (regularFileFilter) Matches(uri fyne.URI) bool {
	path, err := localPath(uri)
	if err != nil {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func (d *desktop) pickFile(title string, selected func(string)) {
	picker := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			d.showError(err)
			return
		}
		if reader == nil {
			return
		}
		path, pathErr := localPath(reader.URI())
		closeErr := reader.Close()
		if err := errors.Join(pathErr, closeErr); err != nil {
			d.showError(err)
			return
		}
		selected(path)
	}, d.window)
	picker.SetTitleText(title)
	picker.SetConfirmText(d.t("Ouvrir", "Open"))
	picker.SetDismissText(d.t("Annuler", "Cancel"))
	picker.SetFilter(regularFileFilter{})
	picker.Resize(fyne.NewSize(640, 430))
	picker.Show()
}

func (d *desktop) pickFolder(title string, selected func(string)) {
	picker := dialog.NewFolderOpen(func(uri fyne.ListableURI, err error) {
		if err != nil {
			d.showError(err)
			return
		}
		if uri == nil {
			return
		}
		path, err := localPath(uri)
		if err != nil {
			d.showError(err)
			return
		}
		selected(path)
	}, d.window)
	picker.SetTitleText(title)
	picker.SetConfirmText(d.t("Choisir", "Choose"))
	picker.SetDismissText(d.t("Annuler", "Cancel"))
	picker.Resize(fyne.NewSize(640, 430))
	picker.Show()
}

type outputPicker struct {
	content   *fyne.Container
	directory string
	location  *widget.Label
	choose    *widget.Button
	name      *widget.Entry
	suffix    *widget.Label
}

func newOutputPicker(d *desktop, nameLabel, defaultName string, changed func()) *outputPicker {
	out := &outputPicker{
		location: pathLabel(d.t("Aucun dossier choisi", "No folder selected")),
		name:     widget.NewEntry(),
		suffix:   widget.NewLabel(""),
	}
	out.choose = widget.NewButtonWithIcon(d.t("Choisir le dossier", "Choose folder"), theme.FolderOpenIcon(), func() {
		d.pickFolder(d.t("Choisir le dossier de destination", "Choose the destination folder"), func(path string) {
			out.directory = path
			out.location.SetText(path)
			changed()
		})
	})
	out.name.SetText(defaultName)
	out.name.OnChanged = func(string) { changed() }
	out.content = container.NewVBox(
		container.NewBorder(nil, nil, nil, out.choose, out.location),
		field(nameLabel, container.NewBorder(nil, nil, nil, out.suffix, out.name)),
	)
	return out
}

func (out *outputPicker) setEnabled(enabled bool) {
	setEnabled(enabled, out.choose, out.name)
}

func (out *outputPicker) finalPath() (string, error) {
	if out.directory == "" {
		return "", l10n.NewError("Choisissez le dossier de destination.", "Choose the destination folder.")
	}
	name, err := validOutputName(out.name.Text, out.suffix.Text)
	if err != nil {
		return "", err
	}
	return filepath.Join(out.directory, name), nil
}

func validOutputName(input, suffix string) (string, error) {
	name := strings.TrimSpace(input)
	if suffix != "" && strings.HasSuffix(strings.ToLower(name), suffix) {
		name = name[:len(name)-len(suffix)]
	}
	if name == "" || name == "." || name == ".." ||
		strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") ||
		strings.ContainsAny(name, "/\\<>:\"|?*") || strings.ContainsFunc(name, unicode.IsControl) ||
		!filepath.IsLocal(name) {
		return "", l10n.NewError("Choisissez un nom simple pour la destination.", "Choose a simple name for the destination.")
	}
	return name + suffix, nil
}

func (d *desktop) copy(value string) {
	d.clipboardGuard.cancel()
	fyne.CurrentApp().Clipboard().SetContent(value)
}
