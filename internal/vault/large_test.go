package vault

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The source is sparse, but the entire stream passes through the real
// pipeline and all restored bytes are written to disk and compared.
func TestLargeVaultRoundTrip(t *testing.T) {
	if os.Getenv("KYBERVAULT_LARGE_TEST") != "1" {
		t.Skip("set KYBERVAULT_LARGE_TEST=1 to run the 5 GiB restore")
	}
	dir := t.TempDir()
	const size = (int64(5) << 30) + 137
	name := filepath.Join(dir, "large.bin")
	src, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	for pos := int64(0); pos < size; pos += 31 << 20 {
		if _, err := src.WriteAt([]byte("binary transfer test"), pos); err != nil {
			src.Close()
			t.Fatal(err)
		}
	}
	if err := src.Truncate(size); err != nil {
		src.Close()
		t.Fatal(err)
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}
	req := EncryptRequest{
		Sources: []string{name}, Destination: filepath.Join(dir, "large.tar.age.pgp.ascon"),
		Mode: ModeUltraParano, Passphrase: "synthetic large vault fixture", Compress: true, PadSize: true,
	}
	var last Progress
	report := func(p Progress) { last = p }
	if err := Encrypt(t.Context(), req, report); err != nil {
		t.Fatal(err)
	}
	if last.InputBytes != size || last.OutputBytes <= 0 {
		t.Fatalf("encryption counts: %+v", last)
	}
	target := filepath.Join(dir, "restored")
	restore := DecryptRequest{Archive: req.Destination, Destination: target, Passphrase: req.Passphrase}
	if err := Decrypt(t.Context(), restore, report); err != nil {
		t.Fatal(err)
	}
	if last.OutputBytes != size {
		t.Fatalf("restore counts: %+v", last)
	}
	digest := func(path string) string {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		h := sha256.New()
		if n, err := io.Copy(h, f); err != nil || n != size {
			t.Fatalf("read %d bytes: %v", n, err)
		}
		return string(h.Sum(nil))
	}
	if digest(name) != digest(filepath.Join(target, "large.bin")) {
		t.Fatal("restored file differs from source")
	}
	checkNoStage(t, dir)
}
