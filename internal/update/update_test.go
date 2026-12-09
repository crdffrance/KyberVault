package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNumberedChannelsDiscoverStableOutsideListing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			fmt.Fprint(w, `{"tag_name":"v1.2.3","prerelease":false}`)
		case "/releases":
			fmt.Fprint(w, `[{"tag_name":"v1.2.4-beta.1","prerelease":true}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	for _, channel := range []string{"alpha", "beta"} {
		releases, err := discoverReleases(t.Context(), server.Client(), channel, server.URL+"/releases", server.URL+"/latest")
		if err != nil || len(releases) != 2 || releases[0].Tag != "v1.2.3" ||
			!releaseMatchesChannel(channel, releases[0]) {
			t.Fatalf("%s discovery = %+v, %v", channel, releases, err)
		}
	}
}

func TestCopyVerifiedPackagePreservesAuthenticatedBytes(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "download")
	payload := []byte("verified package")
	digest := sha256.Sum256(payload)
	asset := Asset{Size: int64(len(payload)), SHA256: hex.EncodeToString(digest[:])}
	if err := os.WriteFile(source, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := copyVerifiedPackage(source, filepath.Join(dir, "snapshot"), asset)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if err := os.WriteFile(source, bytes.Repeat([]byte("x"), len(payload)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := copyVerifiedPackage(source, filepath.Join(dir, "second"), asset); err == nil {
		t.Fatal("copy accepted a same-size mismatch")
	}
	untouched := make([]byte, len(payload))
	if _, err := snapshot.Read(untouched); err != nil || !bytes.Equal(untouched, payload) {
		t.Fatalf("verified copy changed: %q, %v", untouched, err)
	}
}

func TestReleaseListPaginatesBeyondFormerTotalSizeLimit(t *testing.T) {
	const total = 12
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/releases" || r.URL.Query().Get("per_page") != strconv.Itoa(releasePageSize) {
			t.Errorf("unexpected release request: %s", r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		page, err := strconv.Atoi(r.URL.Query().Get("page"))
		if err != nil || page < 1 || page > 2 {
			t.Errorf("unexpected page: %q", r.URL.Query().Get("page"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var batch []map[string]any
		for i := (page - 1) * releasePageSize; i < min(page*releasePageSize, total); i++ {
			batch = append(batch, map[string]any{
				"tag_name": fmt.Sprintf("main-%040x", i),
				"body":     strings.Repeat("release notes", 1000),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(batch); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()

	releases, err := listReleases(context.Background(), server.Client(), server.URL+"/releases")
	if err != nil {
		t.Fatal(err)
	}
	lastTag := ""
	if len(releases) != 0 {
		lastTag = releases[len(releases)-1].Tag
	}
	if len(releases) != total || requests.Load() != 2 || lastTag != fmt.Sprintf("main-%040x", total-1) {
		t.Fatalf("got %d releases in %d requests; last tag = %q", len(releases), requests.Load(), lastTag)
	}
}

func testManifest(tag string, generation uint64) Manifest {
	m := Manifest{Format: 1, Tag: tag, Generation: generation}
	for _, item := range []struct{ platform, suffix string }{
		{"windows-amd64", "-windows-amd64.exe"},
		{"macos-amd64", "-macos-amd64-unsigned.tar.gz"},
		{"macos-arm64", "-macos-arm64-unsigned.tar.gz"},
		{"linux-amd64-deb", "-linux-amd64.deb"},
		{"linux-amd64", "-linux-amd64.tar.gz"},
	} {
		m.Assets = append(m.Assets, Asset{Platform: item.platform, Name: "KyberVault-" + tag + item.suffix,
			Size: 1, SHA256: strings.Repeat("a", 64)})
	}
	return m
}

func TestSignedManifestRejectsTamperingAndDuplicateAssets(t *testing.T) {
	seed := sha256.Sum256([]byte("KyberVault update test key"))
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	m := testManifest("v1.2.3", 42)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := private.SignDeterministic(raw, &mldsa.Options{Context: signContext})
	if err != nil {
		t.Fatal(err)
	}
	sig := []byte(base64.StdEncoding.EncodeToString(signed))
	if _, err := verifyWithKey(raw, sig, private.PublicKey().Bytes()); err != nil {
		t.Fatal(err)
	}
	changed := append([]byte(nil), raw...)
	changed[len(changed)-2] ^= 1
	if _, err := verifyWithKey(changed, sig, private.PublicKey().Bytes()); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	m.Assets[4] = m.Assets[3]
	raw, _ = json.Marshal(m)
	signed, err = private.SignDeterministic(raw, &mldsa.Options{Context: signContext})
	if err != nil {
		t.Fatal(err)
	}
	sig = []byte(base64.StdEncoding.EncodeToString(signed))
	if _, err := verifyWithKey(raw, sig, private.PublicKey().Bytes()); err == nil {
		t.Fatal("a signed manifest with a duplicate platform was accepted")
	}
}

func TestNoRollbackOrChannelSwitch(t *testing.T) {
	old := "main-" + strings.Repeat("a", 40)
	next := testManifest("main-"+strings.Repeat("b", 40), 12)
	if newer(old, 12, next) || !newer(old, 11, next) {
		t.Fatal("development build ordering failed")
	}
	if newer("v1.2.3", 1, next) || newer(old, 1, testManifest("v1.2.4", 13)) {
		t.Fatal("update crossed release channels")
	}
	if newer("v1.2.3", 1, testManifest("v1.2.2", 100)) || !newer("v1.2.3", 1, testManifest("v1.3.0", 2)) {
		t.Fatal("stable semantic version ordering failed")
	}
	alpha := "v0.1.1-alpha.1"
	if channel(alpha) != "alpha" || testManifest(alpha, 1).Validate() != nil {
		t.Fatal("valid alpha release was rejected")
	}
	beta := "v0.1.1-beta.1"
	if channel(beta) != "beta" || testManifest(beta, 1).Validate() != nil {
		t.Fatal("valid beta release was rejected")
	}
	for _, invalid := range []string{"v0.1.1-alpha.0", "v0.1.1-alpha.01", "v0.1.1-beta.0", "v0.1.1-beta.01", "v0.1.1-rc.1", "v0.1.1-alpha.1-extra", "v0.1.1-beta.9999999999999999999999999", "v0.1.1-alpha.9999999999999999999999999"} {
		if testManifest(invalid, 1).Validate() == nil {
			t.Fatalf("invalid prerelease tag %q was accepted", invalid)
		}
	}
	if !newer(alpha, 1, testManifest("v0.1.1-alpha.2", 2)) ||
		!newer(alpha, 1, testManifest(beta, 2)) ||
		!newer(alpha, 1, testManifest("v0.1.1", 3)) ||
		!newer(alpha, 1, testManifest("v0.1.2-alpha.1", 4)) ||
		!newer(beta, 1, testManifest("v0.1.1-beta.2", 2)) ||
		!newer(beta, 1, testManifest("v0.1.1", 3)) ||
		!laterRelease("v0.1.2-alpha.1", "v0.1.1") {
		t.Fatal("prerelease update ordering failed")
	}
	if newer(alpha, 1, testManifest("v0.1.1-alpha.1", 2)) ||
		newer(alpha, 1, testManifest("v0.1.0", 3)) ||
		newer(beta, 1, testManifest("v0.1.1-alpha.9", 3)) ||
		newer(beta, 1, testManifest("v0.1.0", 3)) ||
		newer("v0.1.1", 1, testManifest("v0.1.2-alpha.1", 2)) ||
		newer("v0.1.1", 1, testManifest("v0.1.2-beta.1", 2)) {
		t.Fatal("prerelease rollback or stable-to-prerelease update accepted")
	}
}

func TestSelectedUpdateChannelsPreserveOrdering(t *testing.T) {
	for _, tt := range []struct {
		current, preference, candidate string
		want                           bool
	}{
		{"v0.1.1-beta.1", "stable", "v0.1.1-beta.2", false},
		{"v0.1.1-beta.1", "stable", "v0.1.1", true},
		{"v0.1.1-beta.2", "beta", "v0.1.1", true},
		{"v0.1.1-beta.2", "alpha", "v0.1.1", true},
		{"v0.1.1-beta.2", "stable", "v0.1.1", true},
		{"v0.1.1-alpha.6", "alpha", "v0.1.1", true},
		{"v0.1.1-alpha.6", "stable", "v0.1.1", true},
		{"v0.1.1-beta.1", "beta", "v0.1.1-beta.2", true},
		{"v0.1.1-beta.1", "beta", "v0.1.2-alpha.1", false},
		{"v0.1.1-beta.1", "alpha", "v0.1.2-alpha.1", true},
		{"v0.1.1-beta.1", "alpha", "v0.1.1-alpha.99", false},
		{"v0.1.1", "alpha", "v0.1.1-beta.99", false},
		{"v0.1.1", "alpha", "v0.1.2-alpha.1", true},
		{"v0.1.1-beta.2", "bogus", "v0.1.2-alpha.1", false},
		{"v0.1.1-beta.2", "bogus", "v0.1.2-beta.1", true},
		{"dev", "alpha", "v0.1.2-alpha.1", false},
	} {
		got := NewerForChannel(tt.current, 1, testManifest(tt.candidate, 2), tt.preference)
		if got != tt.want {
			t.Errorf("NewerForChannel(%q, %q, %q) = %t, want %t", tt.current, tt.preference, tt.candidate, got, tt.want)
		}
	}
	main := "main-" + strings.Repeat("a", 40)
	otherMain := testManifest("main-"+strings.Repeat("b", 40), 2)
	if EffectiveChannel(main, "alpha") != "main" || !NewerForChannel(main, 1, otherMain, "alpha") || NewerForChannel(main, 1, testManifest("v1.0.0", 2), "stable") {
		t.Fatal("development builds must remain on their own channel")
	}
}

func TestSelectedChannelFiltersGitHubReleaseFlags(t *testing.T) {
	for _, tt := range []struct {
		selected, tag    string
		prerelease, want bool
	}{
		{"stable", "v0.1.1-beta.2", true, false},
		{"stable", "v0.1.1", false, true},
		{"beta", "v0.1.2-alpha.1", true, false},
		{"beta", "v0.1.1-beta.2", true, true},
		{"beta", "v0.1.1", false, true},
		{"alpha", "v0.1.2-alpha.1", true, true},
		{"alpha", "v0.1.1", false, true},
		{"alpha", "v0.1.1", true, false},
	} {
		got := releaseMatchesChannel(tt.selected, release{Tag: tt.tag, Prerelease: tt.prerelease})
		if got != tt.want {
			t.Errorf("releaseMatchesChannel(%q, %q, prerelease=%t) = %t, want %t", tt.selected, tt.tag, tt.prerelease, got, tt.want)
		}
	}
}

func TestReleaseChannelFlags(t *testing.T) {
	for _, tt := range []struct {
		installed string
		release   release
		want      bool
	}{
		{"alpha", release{Tag: "v0.1.1-alpha.2", Prerelease: true}, true},
		{"alpha", release{Tag: "v0.1.1-beta.1", Prerelease: true}, true},
		{"alpha", release{Tag: "v0.1.1", Prerelease: false}, true},
		{"alpha", release{Tag: "v0.1.1", Prerelease: true}, false},
		{"alpha", release{Tag: "main-" + strings.Repeat("a", 40), Prerelease: true}, false},
		{"stable", release{Tag: "v0.1.2-alpha.1", Prerelease: true}, false},
		{"stable", release{Tag: "v0.1.2-beta.1", Prerelease: true}, false},
		{"stable", release{Tag: "v0.1.2", Prerelease: false}, true},
		{"beta", release{Tag: "v0.1.1-beta.2", Prerelease: true}, true},
		{"beta", release{Tag: "v0.1.1", Prerelease: false}, true},
		{"beta", release{Tag: "v0.1.2-alpha.1", Prerelease: true}, false},
		{"beta", release{Tag: "v0.1.1-beta.2", Prerelease: false}, false},
		{"main", release{Tag: "v0.1.1-alpha.1", Prerelease: true}, false},
		{"main", release{Tag: "main-" + strings.Repeat("a", 40), Prerelease: true}, true},
		{"alpha", release{Tag: "v0.1.1-alpha.2", Prerelease: true, Draft: true}, false},
	} {
		if got := releaseMatchesChannel(tt.installed, tt.release); got != tt.want {
			t.Errorf("releaseMatchesChannel(%q, %+v) = %t, want %t", tt.installed, tt.release, got, tt.want)
		}
	}
}

func TestVerifyFilesRejectsChangedPackage(t *testing.T) {
	seed := sha256.Sum256([]byte("KyberVault update test key"))
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	m := testManifest("v1.2.3", 42)
	payload := []byte("safe package")
	h := sha256.Sum256(payload)
	m.Assets[0].Size = int64(len(payload))
	m.Assets[0].SHA256 = hex.EncodeToString(h[:])
	dir := t.TempDir()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := private.SignDeterministic(raw, &mldsa.Options{Context: signContext})
	if err != nil {
		t.Fatal(err)
	}
	sig := []byte(base64.StdEncoding.EncodeToString(signed))
	if err := os.WriteFile(filepath.Join(dir, ManifestName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SignatureName), sig, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, m.Assets[0].Name)
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	verify := func(raw, sig []byte) (Manifest, error) {
		return verifyWithKey(raw, sig, private.PublicKey().Bytes())
	}
	if _, _, err := verifyFiles(dir, "windows-amd64", verify); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("evil package"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifyFiles(dir, "windows-amd64", verify); err == nil {
		t.Fatal("tampered package accepted")
	}
}

func TestExtractPackageRejectsTraversalAndLinks(t *testing.T) {
	for _, header := range []tar.Header{
		{Name: "KyberVault.app/../outside", Typeflag: tar.TypeReg, Size: 1},
		{Name: "KyberVault.app/Contents/escape", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
	} {
		t.Run(header.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "update.tar.gz")
			file, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			gzipWriter := gzip.NewWriter(file)
			writer := tar.NewWriter(gzipWriter)
			if err := writer.WriteHeader(&header); err != nil {
				t.Fatal(err)
			}
			if header.Size == 1 {
				writer.Write([]byte("x"))
			}
			writer.Close()
			gzipWriter.Close()
			file.Close()
			input, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			if _, err := extractPackage(input, t.TempDir(), "KyberVault.app"); err == nil {
				t.Fatal("unsafe archive entry accepted")
			}
		})
	}
}
