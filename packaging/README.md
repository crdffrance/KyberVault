# Build and release guide

[Français](README.fr.md) · [Releases](https://github.com/crdffrance/KyberVault/releases)

## Distribution and verification

Successful pushes to `main` publish immutable prereleases tagged `main-<commit SHA>`. A protected `vX.Y.Z` tag on `main` publishes a numbered release. Both workflows build natively on Windows 11 x64, macOS 15 Intel and Apple Silicon, and Ubuntu 24.04 x64. They publish an `.exe`, two macOS `.app` bundles in `.tar.gz` archives, a `.deb`, a portable Linux `.tar.gz`, `SHA256SUMS`, a CycloneDX dependency SBOM, and GitHub build attestations.

**The Windows executable has no Authenticode signature. The macOS application has a complete ad-hoc bundle signature, but no Apple Developer ID signature or notarization.** An ad-hoc signature checks the bundle's internal integrity; it does not identify a publisher or make Gatekeeper trust the app. A GitHub attestation establishes build provenance, not operating-system trust. These limitations apply to numbered releases as well as `main` prereleases.

Download the package for your architecture from [Releases](https://github.com/crdffrance/KyberVault/releases). Compare its SHA-256 digest with `SHA256SUMS` and verify the attestation:

```sh
shasum -a 256 KyberVault-*.tar.gz
gh attestation verify KyberVault-*.tar.gz --repo crdffrance/KyberVault
```

Use the exact downloaded filename rather than the wildcard if multiple archives are in the same directory. On Windows, use `Get-FileHash FILE -Algorithm SHA256` in PowerShell. [GitHub's attestation guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) explains what the verification proves.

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
bash packaging/build.sh v0.1.0
```

The output is in `dist/`. The macOS script signs the completed `.app` ad hoc and runs `codesign --verify --deep --strict`; it does not submit anything to Apple. The CI checks the package on every pull request. The dependency review check blocks PRs that introduce known vulnerabilities of moderate severity or higher, and the Linux job runs `govulncheck` and the race detector. A weekly workflow fuzzes archive paths and OpenPGP headers.

Before relying on a vault, back up the private key and its passphrase separately and test a full restore. Keep the original files until recovery is confirmed.
