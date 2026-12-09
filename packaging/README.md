# CRDF KyberVault build and release guide

[CRDF Labs](https://www.crdf.fr/) · [Français](README.fr.md) · [Releases](https://github.com/crdffrance/KyberVault/releases)

## Distribution and verification

Successful pushes to `main` publish immutable development prereleases tagged `main-<commit SHA>`. Protected `vX.Y.Z-alpha.N` and `vX.Y.Z-beta.N` tags on `main` publish numbered prereleases; protected `vX.Y.Z` tags publish stable releases. Both workflows build natively on Windows 11 x64, macOS 15 Intel and Apple Silicon, and Ubuntu 24.04 x64. They publish an `.exe`, two macOS `.app` bundles in `.tar.gz` archives, a `.deb`, a portable Linux `.tar.gz`, `SHA256SUMS`, a CycloneDX dependency SBOM, and GitHub build attestations.

For stable release `v0.1.3`, the Debian package version is `0.1.3`; Debian orders the prior `0.1.2` package before it. The application and release assets use the stable tag.

**The Windows executable has no Authenticode signature. The macOS application has a complete ad-hoc bundle signature, but no Apple Developer ID signature or notarization.** An ad-hoc signature checks the bundle's internal integrity; it does not identify a publisher or make Gatekeeper trust the app. A GitHub attestation establishes build provenance, not operating-system trust. These limitations apply to numbered releases as well as `main` prereleases.

Download the package for your architecture from [Releases](https://github.com/crdffrance/KyberVault/releases). Compare its SHA-256 digest with `SHA256SUMS` and verify the attestation:

```sh
shasum -a 256 KyberVault-*.tar.gz
gh attestation verify KyberVault-*.tar.gz --repo crdffrance/KyberVault
```

Use the exact downloaded filename rather than the wildcard if multiple archives are in the same directory. On Windows, use `Get-FileHash FILE -Algorithm SHA256` in PowerShell. [GitHub's attestation guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) explains what the verification proves.

## Automatic update signing

The updater pins an ML-DSA-65 public key in the application. CI signs `update-manifest.json` with the matching private key and publishes `update-manifest.sig` beside the packages. The manifest binds the release tag, build generation, platform package names, byte lengths and SHA-256 digests. The GUI checks it before downloading and a separate installer checks it again immediately before installation. Unsigned or incorrectly signed releases are never installed by the updater. This signature authenticates update metadata; it is not Authenticode, Apple Developer ID signing or notarization.

The private key generated for this repository is in the local, Git-ignored `.secrets/update-signing-seed.b64` file. Back it up securely off this computer. The repository owner must configure the GitHub Actions repository secret once:

```sh
gh secret set UPDATE_SIGNING_SEED < .secrets/update-signing-seed.b64
```

Numbered releases require this secret and fail before publication if it is absent. Development builds from `main` can still be published without automatic update metadata. A wrong signing key fails the publishing job before the release is created. Do not commit the private key or paste it into a workflow or issue. If it is lost, the pinned public key must be changed in a new application build; older installations cannot trust the replacement key automatically. For a key compromise, stop publishing signed updates and distribute a new trusted build out of band.

Development and numbered releases are separate update channels. **Settings → Channel** lets numbered releases choose Stable (stable only), Beta (beta and stable), or Alpha (alpha, beta and stable). The initial choice matches the installed version; every automatic update must still be strictly newer, even after changing channels. `main` builds cannot switch channels automatically. **v0.1.1-alpha.5 cannot recognize beta or stable tags directly: use Updates to install the signed [v0.1.1-alpha.6 bridge](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.1-alpha.6), restart, then use Updates again for [v0.1.3](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.3). Alpha and beta builds with a working updater can receive the stable release from their existing channels. Older alpha builds may still need manual installation.** The app checks at startup by default; **Settings → Check when the app opens** can disable this check. **Updates → Check for updates** remains available manually, and installation always needs confirmation. A user-writable installation is needed for Windows and the portable Linux archive; Debian installation requires `pkexec` and system permission. The Debian installer passes the package through standard input to a privileged process, which verifies a root-private copy against the signed size and SHA-256 before running `dpkg`; this flow still needs a real polkit integration check on the supported Linux systems. On macOS, the app must run from a writable `KyberVault.app` bundle. Gatekeeper can still block an ad-hoc signed, unnotarized update.

## Recovering from an update check error

Builds before [main-b87bb71](https://github.com/crdffrance/KyberVault/releases/tag/main-b87bb71c07f8efb2f10dda7c7989916398054a77) can report `update check failed: release list exceeds its size limit`. They requested 30 GitHub releases in one response but rejected a list larger than 128 KiB. The failed check stops before downloading or installing anything; it does not change vaults or key backups.

Download `main-b87bb71` or a newer `main` prerelease from [Releases](https://github.com/crdffrance/KyberVault/releases). Choose `macos-arm64` for Apple Silicon, `macos-amd64` for Intel, `windows-amd64` for Windows, or the appropriate Linux package. Verify the SHA-256 digest and provenance as described above, then install the package in place of the older application. On macOS, replace the whole `KyberVault.app` bundle rather than copying files into it. A numbered alpha does not update to a `main` prerelease automatically, so this transition also requires manual installation.

The fixed checker reads up to 30 releases in pages of 10, with a 1 MiB response limit per page. It still accepts an update only after verifying the pinned ML-DSA-65 signature, package size, and SHA-256 digest.

## Opening on macOS

After verification, extract the archive that matches your Mac (`arm64` for Apple Silicon; `amd64` for Intel) and move `KyberVault.app` to Applications. When Gatekeeper blocks it, try opening it once, then use **System Settings → Privacy & Security → Open Anyway** if you have verified and trust this exact release. This is a per-app override offered by macOS, and it may be unavailable under a managed Mac's policy. Do not disable Gatekeeper globally or remove the quarantine attribute. [Apple's instructions](https://support.apple.com/en-us/102445)

If macOS reports that the app is damaged, check the downloaded digest and the bundle signature:

```sh
codesign --verify --deep --strict --verbose=2 /Applications/KyberVault.app
```

An invalid signature indicates a damaged or altered bundle; do not override the warning. The CI verifies the complete bundle before publication, including after extraction from the release archive.

## Building locally

Install Go 1.27.4 and the [Fyne platform prerequisites](https://docs.fyne.io/started/quick/). On a native build host:

```sh
bash packaging/build.sh v0.1.3
```

The output is in `dist/`. The macOS script signs the completed `.app` ad hoc and runs `codesign --verify --deep --strict`; it does not submit anything to Apple. The CI checks the package and runs uncached encryption/decryption round trips on every pull request and `main` push. The dependency review check blocks PRs that introduce known vulnerabilities of moderate severity or higher, and the Linux job runs `govulncheck` and the race detector. A weekly workflow fuzzes archive paths, OpenPGP headers, and Ultra Parano headers. [Automated testing guide](../docs/TESTING.md)

Before relying on a vault, back up the private key and its passphrase separately and test a full restore. Keep the original files until recovery is confirmed.
