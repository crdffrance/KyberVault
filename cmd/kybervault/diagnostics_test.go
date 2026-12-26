package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestDiagnosticExportOnlyIncludesPreview(t *testing.T) {
	private := "/home/alice/private/secret.key"
	err := errors.Join(errors.New("secret phrase"), &os.PathError{Op: "write", Path: private, Err: vault.ErrInsufficientSpace})
	report := diagnosticFor(restoreJob, vault.Progress{Phase: "process", Processed: 7, Total: 10}, err)
	if report.Category != "disk-space" || report.Percent == nil || *report.Percent != 70 {
		t.Fatalf("unexpected report: %s", report.text())
	}
	dir := t.TempDir()
	path, err := report.save(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != dir || string(data) != report.text() || strings.Contains(string(data), "secret") ||
		strings.Contains(string(data), "alice") || !json.Valid(data) {
		t.Fatal("export must match the safe preview")
	}
	second, err := report.save(dir)
	if err != nil || second == path {
		t.Fatalf("report export overwrote previous file: %v", err)
	}
}

func TestDiagnosticCategoriesAndUnknownInput(t *testing.T) {
	for err, category := range map[error]string{
		io.ErrUnexpectedEOF: "unexpected-end", io.ErrShortWrite: "incomplete-write", os.ErrPermission: "permission-denied",
		os.ErrExist: "already-exists", os.ErrNotExist: "not-found", os.ErrDeadlineExceeded: "timeout", errors.New("private"): "other",
	} {
		report := diagnosticFor("private", vault.Progress{Phase: "private", Total: 100}, err)
		if report.Category != category || strings.Contains(report.text(), "private") || report.Percent != nil {
			t.Fatalf("unrecognised diagnostic field in %s", report.text())
		}
	}
}
