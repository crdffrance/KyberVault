package vault

import (
	"errors"
	"math"

	"github.com/crdffrance/KyberVault/internal/l10n"
)

// ErrInsufficientSpace also covers quotas and write failures after preflight.
var ErrInsufficientSpace = l10n.NewError(
	"Espace insuffisant. Libérez de l’espace ou choisissez un autre volume.",
	"Not enough disk space. Free up space or choose another volume.")

type spaceProbe func(directory string) (int64, error)

func (probe spaceProbe) check(directory string, required int64) error {
	if required <= 0 {
		return nil
	}
	available, err := probe(directory)
	// Some mounts cannot report a useful number. Writes and Sync remain
	// authoritative, including when another process consumes space later.
	if err != nil || available >= required {
		return nil
	}
	const mib = 1 << 20
	return l10n.Errorf(
		"%w Minimum estimé pour cette étape : %d Mio. Espace disponible : %d Mio.",
		"%w Estimated minimum for this step: %d MiB. Available: %d MiB.",
		ErrInsufficientSpace, (required-1)/mib+1, available/mib)
}

func classifySpaceError(err error) error {
	if err != nil && diskFull(err) {
		return errors.Join(ErrInsufficientSpace, err)
	}
	return err
}

// minimumVaultBytes is a lower bound, not a reservation. Omit variable
// envelope and manifest headers, filesystem metadata and allocation rounding.
func minimumVaultBytes(req EncryptRequest, minimumTar int64) int64 {
	size := minimumTar
	if req.Compress {
		// Never reject a compressible input based on its uncompressed size.
		size = int64(len(compressedPayloadMagic)) + (size-1)/maxDeflateRatio + 1
	}
	if req.PadSize {
		q := paddingQuantum(size)
		size = addSpace(size, (q-size%q)%q)
	}
	// Each layer adds at least one 16-byte authentication tag for each
	// 64 KiB of input. The outer layers also cover the inner tags.
	layers := 1
	switch req.Mode {
	case ModeParano:
		layers = 2
	case ModeUltraParano:
		layers = 3
	}
	for range layers {
		size = addSpace(size, 16*((size-1)/(64<<10)+1))
	}
	if req.Recovery {
		size = addSpace(size, recoveryBytes(size))
	}
	return size
}

func addSpace(size, extra int64) int64 {
	return min(size, math.MaxInt64-extra) + extra
}

// The recovery file contains a 16-byte header and one record per stripe.
func recoveryBytes(size int64) int64 { return 16 + recoveryStripes(size)*recordSize }
