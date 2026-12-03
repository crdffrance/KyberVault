// Package l10n keeps localized diagnostic text with the original error chain.
package l10n

import (
	"errors"
	"fmt"
	"strings"
)

type localizedError struct {
	french  error
	english string
}

func (e *localizedError) Error() string { return e.french.Error() }
func (e *localizedError) Unwrap() error { return errors.Unwrap(e.french) }

// NewError uses French for the ordinary error string. FormatError selects the
// application language at the boundary where the message is shown.
func NewError(french, english string) error {
	return &localizedError{french: errors.New(french), english: english}
}

// Errorf formats both messages with the same arguments. A single %w preserves
// the original cause, including errors.Is and errors.As checks.
func Errorf(french, english string, args ...any) error {
	translated := make([]any, len(args))
	for i, arg := range args {
		if cause, ok := arg.(error); ok {
			translated[i] = errors.New(FormatError(cause, true))
		} else {
			translated[i] = arg
		}
	}
	return &localizedError{
		french:  fmt.Errorf(french, args...),
		english: fmt.Errorf(english, translated...).Error(),
	}
}

func FormatError(err error, english bool) string {
	if err == nil {
		return ""
	}
	if !english {
		return err.Error()
	}
	switch value := err.(type) {
	case *localizedError:
		return value.english
	case interface{ Unwrap() []error }:
		causes := value.Unwrap()
		if len(causes) == 0 {
			return err.Error()
		}
		original, translated := make([]string, len(causes)), make([]string, len(causes))
		for i, cause := range causes {
			original[i] = cause.Error()
			translated[i] = FormatError(cause, true)
		}
		// errors.Join uses newline-separated causes. Other multi-errors can
		// carry their own context, which must be kept in the diagnostics.
		if err.Error() == strings.Join(original, "\n") {
			return strings.Join(translated, "\n")
		}
	default:
	}
	return err.Error()
}
