package vault

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/crdffrance/KyberVault/internal/l10n"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type source struct {
	path string
	info fs.FileInfo
}

// NormalizeSources validates the selection and returns one entry per selected root.
func NormalizeSources(paths []string) ([]string, error) {
	sources, err := selectedSources(paths)
	if err != nil {
		return nil, err
	}
	result := make([]string, 0, len(sources))
	for _, source := range sources {
		result = append(result, source.path)
	}
	return result, nil
}

func selectedSources(paths []string) ([]source, error) {
	if len(paths) == 0 {
		return nil, l10n.NewError("ajoutez au moins un fichier ou un dossier", "add at least one file or folder")
	}
	sources := make([]source, 0, len(paths))
	seen := make(map[string]bool)
	directories := make(map[string]bool)
	for _, name := range paths {
		if name == "" {
			return nil, l10n.NewError("le chemin d’un élément est vide", "an item has an empty path")
		}
		absolute, err := filepath.Abs(name)
		if err != nil {
			return nil, err
		}
		info, err := os.Lstat(absolute)
		if err != nil {
			return nil, err
		}
		if err := supportedSource(info); err != nil {
			return nil, l10n.Errorf("%q : %w", "%q: %w", absolute, err)
		}
		// Resolve aliases of the parent so duplicate selections and output
		// containment checks use the same path.
		absolute, err = filepath.EvalSymlinks(absolute)
		if err != nil {
			return nil, err
		}
		if seen[absolute] {
			continue
		}
		seen[absolute] = true
		if info.IsDir() {
			directories[absolute] = true
		}
		sources = append(sources, source{path: absolute, info: info})
	}

	names := make(map[string]bool)
	selected := make([]source, 0, len(sources))
	for _, source := range sources {
		if selectedAncestor(source.path, directories) {
			continue
		}
		base := filepath.Base(source.path)
		if !portableComponent(base) {
			return nil, l10n.Errorf("nom incompatible entre plateformes : %q", "name is not compatible across platforms: %q", base)
		}
		key := portableKey(base)
		if names[key] {
			return nil, l10n.Errorf("plusieurs éléments portent le nom %q", "multiple items have the name %q", base)
		}
		names[key] = true
		selected = append(selected, source)
	}
	return selected, nil
}

func selectedAncestor(child string, directories map[string]bool) bool {
	for parent := filepath.Dir(child); parent != child; parent = filepath.Dir(child) {
		if directories[parent] {
			return true
		}
		child = parent
	}
	return false
}

// directoryContains compares filesystem identities so case and normalization
// aliases on a case-insensitive volume cannot hide a nested destination.
func directoryContains(directory fs.FileInfo, child string) (bool, error) {
	for {
		info, err := os.Stat(child)
		if err != nil {
			return false, err
		}
		if os.SameFile(info, directory) {
			return true, nil
		}
		parent := filepath.Dir(child)
		if parent == child {
			return false, nil
		}
		child = parent
	}
}

func supportedSource(info fs.FileInfo) error {
	if isLink(info) || (!info.IsDir() && !info.Mode().IsRegular()) {
		return l10n.NewError("les liens et les fichiers spéciaux sont exclus", "links and special files are not supported")
	}
	return nil
}

func archivePath(name string, directory bool) (string, error) {
	if directory {
		name = strings.TrimSuffix(name, "/")
	}
	// Bound PAX paths before checking and allocating implicit ancestor names.
	if len(name) > 4096 || strings.Count(name, "/") >= 256 {
		return "", l10n.NewError("chemin trop long ou trop profond dans le coffre", "path is too long or too deep in the vault")
	}
	if name == "." || !fs.ValidPath(name) {
		return "", l10n.Errorf("chemin interdit dans le coffre : %q", "path not allowed in the vault: %q", name)
	}
	for component := range strings.SplitSeq(name, "/") {
		if !portableComponent(component) {
			return "", l10n.Errorf("nom incompatible entre plateformes : %q", "name is not compatible across platforms: %q", component)
		}
	}
	return name, nil
}

func portableComponent(name string) bool {
	if len(name) == 0 || len(name) > 255 || !utf8.ValidString(name) ||
		strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, character := range name {
		if unicode.IsControl(character) || strings.ContainsRune(`<>:"/\|?*`, character) {
			return false
		}
	}

	// Windows also reserves these device names when an extension is present.
	stem, _, _ := strings.Cut(name, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT") {
		remainder := stem[3:]
		if remainder != "" && strings.Contains("123456789¹²³", remainder) && utf8.RuneCountInString(remainder) == 1 {
			return false
		}
	}
	return true
}

func portableKey(name string) string {
	return norm.NFC.String(cases.Fold().String(name))
}

type archiveEntry struct {
	name      string
	directory bool
	explicit  bool
}

// archiveNames detects collisions on case-insensitive and normalizing volumes,
// including collisions involving parents omitted from a TAR header.
type archiveNames map[string]archiveEntry

func (names archiveNames) add(name string, directory bool) error {
	key := portableKey(name)
	for parent, parentKey := path.Dir(name), path.Dir(key); parent != "."; parent, parentKey = path.Dir(parent), path.Dir(parentKey) {
		entry, found := names[parentKey]
		if found && (entry.name != parent || !entry.directory) {
			return l10n.Errorf("collision de noms dans le coffre : %q", "conflicting name in the vault: %q", parent)
		}
		if !found {
			names[parentKey] = archiveEntry{name: parent, directory: true}
		}
	}
	if entry, found := names[key]; found && (entry.name != name || entry.directory != directory || entry.explicit) {
		return l10n.Errorf("collision de noms dans le coffre : %q", "conflicting name in the vault: %q", name)
	}
	names[key] = archiveEntry{name: name, directory: directory, explicit: true}
	return nil
}
