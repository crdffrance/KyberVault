package l10n

import (
	"errors"
	"io/fs"
	"testing"
)

func TestFormatErrorPreservesWrappedCauses(t *testing.T) {
	cause := Errorf("destination existante : %w", "destination already exists: %w", fs.ErrExist)
	err := Errorf("coffre %q : %w", "archive %q: %w", "Projet", cause)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatal("localization lost the underlying error")
	}
	if got, want := FormatError(err, true), `archive "Projet": destination already exists: file already exists`; got != want {
		t.Fatalf("English message = %q, want %q", got, want)
	}
	if got, want := err.Error(), `coffre "Projet" : destination existante : file already exists`; got != want {
		t.Fatalf("French message = %q, want %q", got, want)
	}
	joined := errors.Join(err, NewError("autre erreur", "another error"))
	if got, want := FormatError(joined, true), "archive \"Projet\": destination already exists: file already exists\nanother error"; got != want {
		t.Fatalf("join was not translated: %q", got)
	}
}
