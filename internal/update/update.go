// Package update verifies KyberVault release metadata and packages before installation.
package update

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/crdffrance/KyberVault/internal/privatefs"
)

const (
	RepositoryURL    = "https://github.com/crdffrance/KyberVault"
	apiURL           = "https://api.github.com/repos/crdffrance/KyberVault/releases"
	stableAPIURL     = "https://api.github.com/repos/crdffrance/KyberVault/releases/latest"
	ManifestName     = "update-manifest.json"
	SignatureName    = "update-manifest.sig"
	signContext      = "KyberVault update manifest v1"
	maxManifest      = 16 << 10
	maxSignature     = 8 << 10
	maxPackage       = 512 << 20
	releasePageSize  = 10
	releasePageCount = 3 // Inspect the same 30 most recent releases as before.
	maxReleasePage   = 1 << 20
)

// The corresponding private seed is kept outside Git and supplied to CI as an Actions secret.
const publicKeyBase64 = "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"

var (
	errNotFound = errors.New("update resource not found")
	mainTag     = regexp.MustCompile(`^main-[0-9a-f]{40}$`)
	stableTag   = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	alphaTag    = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-alpha\.([1-9][0-9]*)$`)
	betaTag     = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta\.([1-9][0-9]*)$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Asset struct {
	Platform string `json:"platform"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

type Manifest struct {
	Format     int     `json:"format"`
	Tag        string  `json:"tag"`
	Generation uint64  `json:"generation"`
	Assets     []Asset `json:"assets"`
}

func (m Manifest) Validate() error {
	if m.Format != 1 || channel(m.Tag) == "" || m.Generation == 0 || len(m.Assets) != 5 {
		return errors.New("invalid update manifest")
	}
	if channel(m.Tag) != "main" {
		if _, err := parseReleaseVersion(m.Tag); err != nil {
			return errors.New("invalid update version")
		}
	}
	want := map[string]string{
		"windows-amd64":   "KyberVault-" + m.Tag + "-windows-amd64.exe",
		"macos-amd64":     "KyberVault-" + m.Tag + "-macos-amd64-unsigned.tar.gz",
		"macos-arm64":     "KyberVault-" + m.Tag + "-macos-arm64-unsigned.tar.gz",
		"linux-amd64-deb": "KyberVault-" + m.Tag + "-linux-amd64.deb",
		"linux-amd64":     "KyberVault-" + m.Tag + "-linux-amd64.tar.gz",
	}
	for _, a := range m.Assets {
		name, ok := want[a.Platform]
		if !ok || name != a.Name || a.Size <= 0 || a.Size > maxPackage || !sha256Hex.MatchString(a.SHA256) {
			return errors.New("invalid update asset")
		}
		delete(want, a.Platform)
	}
	if len(want) != 0 {
		return errors.New("missing or duplicate update asset")
	}
	return nil
}

func Verify(raw, encodedSignature []byte) (Manifest, error) {
	key, err := base64.StdEncoding.DecodeString(publicKeyBase64)
	if err != nil {
		return Manifest{}, err
	}
	return verifyWithKey(raw, encodedSignature, key)
}

func verifyWithKey(raw, encodedSignature, key []byte) (Manifest, error) {
	var m Manifest
	if len(raw) == 0 || len(raw) > maxManifest || len(encodedSignature) > maxSignature {
		return m, errors.New("update metadata exceeds its size limit")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encodedSignature)))
	if err != nil || len(signature) != mldsa.MLDSA65SignatureSize {
		return m, errors.New("update signature is invalid")
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key)
	if err != nil || mldsa.Verify(public, raw, signature, &mldsa.Options{Context: signContext}) != nil {
		return m, errors.New("update signature is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return m, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return m, errors.New("trailing update metadata")
	}
	return m, m.Validate()
}

type release struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

type Candidate struct {
	Manifest  Manifest
	Raw       []byte
	Signature []byte
	Asset     Asset
	Channel   string
}

func channel(version string) string {
	if mainTag.MatchString(version) {
		return "main"
	}
	if alphaTag.MatchString(version) {
		return "alpha"
	}
	if betaTag.MatchString(version) {
		return "beta"
	}
	if stableTag.MatchString(version) {
		return "stable"
	}
	return ""
}

// EffectiveChannel returns the selected update channel, or the installed
// version's channel when no valid preference has been saved. Development
// builds cannot safely switch to numbered releases automatically.
func EffectiveChannel(version, preference string) string {
	installed := channel(version)
	if installed == "main" || installed == "" {
		return installed
	}
	switch preference {
	case "stable", "beta", "alpha":
		return preference
	default:
		return installed
	}
}

type releaseVersion struct {
	parts    [3]uint64
	stage    uint8 // alpha < beta < stable for the same numeric version.
	sequence uint64
}

func parseReleaseVersion(tag string) (releaseVersion, error) {
	result := releaseVersion{stage: 2}
	if channel(tag) != "alpha" && channel(tag) != "beta" && channel(tag) != "stable" {
		return result, errors.New("invalid version")
	}
	name := strings.TrimPrefix(tag, "v")
	if core, prerelease, ok := strings.Cut(name, "-"); ok {
		name = core
		kind, sequence, _ := strings.Cut(prerelease, ".")
		if kind == "alpha" {
			result.stage = 0
		} else {
			result.stage = 1
		}
		var err error
		result.sequence, err = strconv.ParseUint(sequence, 10, 64)
		if err != nil {
			return releaseVersion{}, err
		}
	}
	for i, part := range strings.Split(name, ".") {
		value, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return releaseVersion{}, err
		}
		result.parts[i] = value
	}
	return result, nil
}

func laterRelease(candidate, current string) bool {
	next, e1 := parseReleaseVersion(candidate)
	old, e2 := parseReleaseVersion(current)
	if e1 != nil || e2 != nil {
		return false
	}
	for i := range old.parts {
		if next.parts[i] != old.parts[i] {
			return next.parts[i] > old.parts[i]
		}
	}
	if next.stage != old.stage {
		return next.stage > old.stage
	}
	return next.stage != 2 && next.sequence > old.sequence
}

func channelAllows(selected, candidate string) bool {
	switch selected {
	case "main":
		return candidate == "main"
	case "stable":
		return candidate == "stable"
	case "beta":
		return candidate == "beta" || candidate == "stable"
	case "alpha":
		return candidate == "alpha" || candidate == "beta" || candidate == "stable"
	default:
		return false
	}
}

func newerForChannel(current string, build uint64, candidate Manifest, preference string) bool {
	selected := EffectiveChannel(current, preference)
	if !channelAllows(selected, channel(candidate.Tag)) {
		return false
	}
	if selected == "main" {
		return candidate.Generation > build
	}
	return laterRelease(candidate.Tag, current)
}

func newer(current string, build uint64, candidate Manifest) bool {
	return newerForChannel(current, build, candidate, "")
}

func Newer(current string, build uint64, candidate Manifest) bool {
	return newer(current, build, candidate)
}

// NewerForChannel enforces both the chosen channel and strict version ordering.
func NewerForChannel(current string, build uint64, candidate Manifest, preference string) bool {
	return newerForChannel(current, build, candidate, preference)
}

func Platform(executable string) (string, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return "", errors.New("unsupported processor")
	}
	switch runtime.GOOS {
	case "windows":
		if runtime.GOARCH == "amd64" {
			return "windows-amd64", nil
		}
	case "darwin":
		return "macos-" + runtime.GOARCH, nil
	case "linux":
		if runtime.GOARCH == "amd64" {
			if filepath.Clean(executable) == "/usr/bin/kybervault" {
				return "linux-amd64-deb", nil
			}
			return "linux-amd64", nil
		}
	}
	return "", errors.New("unsupported platform")
}

func (m Manifest) ForPlatform(platform string) (Asset, error) {
	for _, a := range m.Assets {
		if a.Platform == platform {
			return a, nil
		}
	}
	return Asset{}, errors.New("no package for this platform")
}

func client() *http.Client {
	return &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.Scheme != "https" {
			return errors.New("insecure update redirect")
		}
		return nil
	}}
}

func get(ctx context.Context, c *http.Client, address string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit {
		return nil, fmt.Errorf("update server returned HTTP %d or oversized content", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit+1))
}

func assetURL(tag, name string) string {
	return RepositoryURL + "/releases/download/" + url.PathEscape(tag) + "/" + url.PathEscape(name)
}

func releaseMatchesChannel(installed string, r release) bool {
	if r.Draft {
		return false
	}
	kind := channel(r.Tag)
	return channelAllows(installed, kind) && (r.Prerelease == (kind != "stable"))
}

func listReleases(ctx context.Context, c *http.Client, endpoint string) ([]release, error) {
	var releases []release
	for page := 1; page <= releasePageCount; page++ {
		address := fmt.Sprintf("%s?per_page=%d&page=%d", endpoint, releasePageSize, page)
		data, err := get(ctx, c, address, maxReleasePage)
		if err != nil {
			return nil, err
		}
		if len(data) > maxReleasePage {
			return nil, errors.New("release page exceeds its size limit")
		}
		var batch []release
		if err := json.Unmarshal(data, &batch); err != nil {
			return nil, err
		}
		if len(batch) > releasePageSize {
			return nil, errors.New("release page contains too many entries")
		}
		releases = append(releases, batch...)
		if len(batch) < releasePageSize {
			break
		}
	}
	return releases, nil
}

// Check discovers the newest cryptographically authenticated release in the
// installed version's default channel.
func Check(ctx context.Context, version string, build uint64, platform string) (*Candidate, error) {
	return CheckForChannel(ctx, version, build, platform, "")
}

// CheckForChannel discovers releases on the selected channel while keeping
// development and numbered versions separate and rejecting version rollback.
func CheckForChannel(ctx context.Context, version string, build uint64, platform, preference string) (*Candidate, error) {
	selected := EffectiveChannel(version, preference)
	if selected == "" {
		return nil, nil
	}
	c := client()
	releases, err := discoverReleases(ctx, c, selected, apiURL, stableAPIURL)
	if err != nil {
		return nil, err
	}
	var best *Candidate
	seen := make(map[string]bool)
	for _, r := range releases {
		if !releaseMatchesChannel(selected, r) || seen[r.Tag] || (selected != "main" && !laterRelease(r.Tag, version)) {
			continue
		}
		hasManifest, hasSignature := false, false
		for _, a := range r.Assets {
			hasManifest = hasManifest || a.Name == ManifestName
			hasSignature = hasSignature || a.Name == SignatureName
		}
		if !hasManifest || !hasSignature {
			continue
		}
		seen[r.Tag] = true
		raw, err := get(ctx, c, assetURL(r.Tag, ManifestName), maxManifest)
		if err != nil || len(raw) > maxManifest {
			continue
		}
		sig, err := get(ctx, c, assetURL(r.Tag, SignatureName), maxSignature)
		if err != nil {
			continue
		}
		m, err := Verify(raw, sig)
		if err != nil || m.Tag != r.Tag || !newerForChannel(version, build, m, selected) {
			continue
		}
		a, err := m.ForPlatform(platform)
		if err != nil {
			continue
		}
		if best == nil || (selected == "main" && m.Generation > best.Manifest.Generation) ||
			(selected != "main" && laterRelease(m.Tag, best.Manifest.Tag)) {
			best = &Candidate{Manifest: m, Raw: raw, Signature: sig, Asset: a, Channel: selected}
		}
	}
	return best, nil
}

func discoverReleases(ctx context.Context, c *http.Client, selected, listing, stable string) ([]release, error) {
	if selected == "main" {
		return listReleases(ctx, c, listing)
	}
	var releases []release
	data, stableErr := get(ctx, c, stable, maxReleasePage)
	if stableErr == nil {
		var latest release
		if len(data) > maxReleasePage {
			stableErr = errors.New("release metadata exceeds its size limit")
		} else if stableErr = json.Unmarshal(data, &latest); stableErr == nil {
			releases = append(releases, latest)
		}
	} else if errors.Is(stableErr, errNotFound) {
		stableErr = nil // No stable GitHub Release has been published yet.
	}
	if selected == "stable" {
		return releases, stableErr
	}
	listed, err := listReleases(ctx, c, listing)
	if err != nil && len(releases) == 0 {
		return nil, errors.Join(err, stableErr)
	}
	return append(releases, listed...), nil
}

// Download writes a verified package and its signed metadata into a private directory.
func Download(ctx context.Context, candidate *Candidate) (dir string, err error) {
	if candidate == nil {
		return "", errors.New("missing update candidate")
	}
	m, err := Verify(candidate.Raw, candidate.Signature)
	if err != nil || m.Tag != candidate.Manifest.Tag {
		return "", errors.New("update manifest changed")
	}
	a, err := m.ForPlatform(candidate.Asset.Platform)
	if err != nil || a != candidate.Asset {
		return "", errors.New("update package changed")
	}
	dir, err = privatefs.TempDir("", "kybervault-update-")
	if err != nil {
		return "", err
	}
	cleanupDir := dir
	defer func() {
		if err != nil {
			os.RemoveAll(cleanupDir)
		}
	}()
	if err = os.WriteFile(filepath.Join(dir, ManifestName), candidate.Raw, 0o600); err != nil {
		return "", err
	}
	if err = os.WriteFile(filepath.Join(dir, SignatureName), candidate.Signature, 0o600); err != nil {
		return "", err
	}
	path := filepath.Join(dir, a.Name)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL(m.Tag, a.Name), nil)
	if err != nil {
		file.Close()
		return "", err
	}
	resp, err := client().Do(req)
	if err != nil {
		file.Close()
		return "", err
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength > a.Size {
		resp.Body.Close()
		file.Close()
		return "", errors.New("invalid package response")
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(file, h), io.LimitReader(resp.Body, a.Size+1))
	resp.Body.Close()
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return "", errors.New("downloaded package failed SHA-256 verification")
	}
	return dir, nil
}

// VerifyFiles rechecks disk contents immediately before the installer changes anything.
func VerifyFiles(dir, platform string) (Manifest, Asset, error) {
	return verifyFiles(dir, platform, Verify)
}

func verifyFiles(dir, platform string, verifier func([]byte, []byte) (Manifest, error)) (Manifest, Asset, error) {
	var m Manifest
	var a Asset
	manifestInfo, err := os.Lstat(filepath.Join(dir, ManifestName))
	if err != nil || !manifestInfo.Mode().IsRegular() || manifestInfo.Size() > maxManifest {
		return m, a, errors.New("staged update manifest is unavailable or oversized")
	}
	signatureInfo, err := os.Lstat(filepath.Join(dir, SignatureName))
	if err != nil || !signatureInfo.Mode().IsRegular() || signatureInfo.Size() > maxSignature {
		return m, a, errors.New("staged update signature is unavailable or oversized")
	}
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return m, a, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, SignatureName))
	if err != nil {
		return m, a, err
	}
	m, err = verifier(raw, sig)
	if err != nil {
		return m, a, err
	}
	a, err = m.ForPlatform(platform)
	if err != nil {
		return m, a, err
	}
	packageInfo, err := os.Lstat(filepath.Join(dir, a.Name))
	if err != nil || !packageInfo.Mode().IsRegular() || packageInfo.Size() != a.Size {
		return m, a, errors.New("staged package is unavailable or has the wrong size")
	}
	f, err := os.Open(filepath.Join(dir, a.Name))
	if err != nil {
		return m, a, err
	}
	defer f.Close()
	return m, a, verifyPackageBytes(io.Discard, f, a)
}

func verifyPackageBytes(dst io.Writer, src io.Reader, asset Asset) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, asset.Size+1))
	if err != nil || n != asset.Size || hex.EncodeToString(h.Sum(nil)) != asset.SHA256 {
		return errors.New("staged package failed SHA-256 verification")
	}
	return nil
}
