package vault

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"filippo.io/age"
	"github.com/crdffrance/KyberVault/internal/l10n"
)

func TestDestinationSpaceProbe(t *testing.T) {
	dir := t.TempDir()
	if n, err := availableBytes(dir); err != nil || n <= 0 {
		t.Fatalf("available bytes = %d, %v", n, err)
	}
	unknown := spaceProbe(func(string) (int64, error) { return 0, os.ErrPermission })
	if err := unknown.check(dir, 1); err != nil {
		t.Fatalf("unavailable statistics blocked an operation: %v", err)
	}
	diskFullErr := syscall.ENOSPC
	if runtime.GOOS == "windows" {
		diskFullErr = syscall.Errno(112) // ERROR_DISK_FULL
	}
	err := classifySpaceError(&os.PathError{Op: "write", Err: diskFullErr})
	if !errors.Is(err, ErrInsufficientSpace) || !errors.Is(err, diskFullErr) {
		t.Fatalf("lost disk-full classification or original error: %v", err)
	}
	if classifySpaceError(os.ErrPermission) != os.ErrPermission {
		t.Fatal("misclassified unrelated write error")
	}
}

func TestDestinationSpaceEstimates(t *testing.T) {
	root := t.TempDir()
	putFile(t, filepath.Join(root, "first"), make([]byte, 513))
	putFile(t, filepath.Join(root, "empty"), nil)
	sources, err := selectedSources([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	raw, tar, err := sourceSize(t.Context(), sources)
	if err != nil || raw != 513 || tar != 1024+3*512+1024 {
		t.Fatalf("raw=%d, TAR=%d, err=%v", raw, tar, err)
	}
	req := EncryptRequest{Mode: ModePassphrase, PadSize: true}
	if got := minimumVaultBytes(req, tar); got != (64<<10)+16 {
		t.Fatalf("padded minimum = %d", got)
	}
	const large = int64(400) << 30
	req.Mode = ModeUltraParano
	encrypted := minimumVaultBytes(req, large)
	req.Recovery = true
	if got := minimumVaultBytes(req, large); got != encrypted+recoveryBytes(encrypted) || got < large+large/16 {
		t.Fatalf("400 GiB with recovery = %d", got)
	}
	if got := minimumVaultBytes(req, math.MaxInt64); got != math.MaxInt64 {
		t.Fatalf("estimate overflow = %d", got)
	}
}

func TestDestinationSpaceFailureIsAtomic(t *testing.T) {
	root := t.TempDir()
	in := filepath.Join(root, "large.bin")
	putFile(t, in, bytes.Repeat([]byte{1}, 2<<20))
	tiny := filepath.Join(root, "first.txt")
	putFile(t, tiny, []byte("one"))
	out := filepath.Join(root, "vault.age")
	req := EncryptRequest{
		Mode: ModePassphrase, Passphrase: "space test phrase",
		Sources: []string{tiny, in}, Destination: out,
	}
	limited := spaceProbe(func(string) (int64, error) { return 128 << 10, nil })
	err := encrypt(t.Context(), req, nil, limited)
	if !errors.Is(err, ErrInsufficientSpace) || !strings.Contains(err.Error(), "Mio") ||
		!strings.Contains(l10n.FormatError(err, true), "Not enough disk space") {
		t.Fatalf("missing localized minimum-space error: %v", err)
	}
	checkAbsent(t, out)
	checkNoStage(t, root)

	// Identical inputs fit with compression. The encrypted size does not
	// predict whether both files will fit during restoration.
	req.Compress = true
	var last Progress
	report := func(p Progress) { last = p }
	if err := encrypt(t.Context(), req, report, limited); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() >= 128<<10 || last.OutputBytes != info.Size() || last.InputBytes != (2<<20)+3 {
		t.Fatalf("compressed size = %d, progress = %+v", info.Size(), last)
	}
	restore := DecryptRequest{
		Archive: out, Destination: filepath.Join(root, "restored"), Passphrase: req.Passphrase,
	}
	full := func(string) (int64, error) { return 0, nil }
	if err := decrypt(t.Context(), restore, nil, full); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("expected full-volume rejection before staging, got %v", err)
	}
	checkAbsent(t, restore.Destination)
	checkNoStage(t, root)
	if err := decrypt(t.Context(), restore, nil, limited); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("expected insufficient space for second entry, got %v", err)
	}
	checkAbsent(t, restore.Destination)
	checkNoStage(t, root)
	if err := Decrypt(t.Context(), restore, report); err != nil {
		t.Fatal(err)
	}
	if last.OutputBytes != (2<<20)+3 || last.InputBytes != info.Size() {
		t.Fatalf("restore progress = %+v", last)
	}
}

func TestDestinationSpaceRecheckedForRecovery(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "sample")
	putFile(t, source, []byte("sample contents"))
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	req := EncryptRequest{
		Mode: ModeHybrid, Recipient: identity.Recipient().String(),
		Sources: []string{source}, Destination: filepath.Join(root, "vault.kvparts"),
		Compress: true, SplitSize: minPartSize, Recovery: true,
	}
	calls := 0
	space := spaceProbe(func(string) (int64, error) {
		calls++
		if calls == 1 {
			return 1 << 20, nil
		}
		return recoveryBytes(1) - 1, nil
	})
	if err := encrypt(t.Context(), req, nil, space); !errors.Is(err, ErrInsufficientSpace) || calls != 2 {
		t.Fatalf("recovery preflight = %v after %d probes", err, calls)
	}
	checkAbsent(t, req.Destination)
	checkNoStage(t, root)

	var last Progress
	if err := Encrypt(t.Context(), req, func(p Progress) { last = p }); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(req.Destination)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
	}
	if last.OutputBytes != total || last.InputBytes != int64(len("sample contents")) {
		t.Fatalf("split size = %d, progress = %+v", total, last)
	}
}
