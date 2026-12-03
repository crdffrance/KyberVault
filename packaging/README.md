# Build and release

[Français](README.fr.md) · [Project guide](../README.md) · [GitHub Actions](https://github.com/crdffrance/KyberVault/actions)

## Build packages

CI builds and tests packages for Windows 11 x64, macOS 15 and later on Intel and Apple Silicon, and Ubuntu 24.04 x64. Pull request and `main` builds use `main-<full commit SHA>` in their filenames and application version. Native package metadata uses `0.0.0` for these development builds.

To build the same packages locally, install Go 1.27.4 and Fyne’s C toolchain for the target system, then run this command from the repository root. [Fyne prerequisites](https://docs.fyne.io/started/quick/)

```sh
bash packaging/build.sh v0.0.0
```

On Windows, use the MSYS2 UCRT64 Bash shell with `mingw-w64-ucrt-x86_64-gcc` and `mingw-w64-ucrt-x86_64-binutils` installed, and make Go available on `PATH`.

The `dist/` directory contains an `.exe` on Windows, an `.app` bundle in a `.tar.gz` archive on macOS, or a `.deb` and a portable `.tar.gz` archive on Linux. For a stable build, the release workflow signs the `.exe` and packages each `.app` in a signed and notarized `.dmg`.

## Automatic main prereleases

Every push to `main` triggers the four native CI builds. After all checks pass, the same workflow publishes a GitHub prerelease tagged `main-<full commit SHA>` with those tested packages, `SHA256SUMS`, and signed GitHub provenance attestations. It verifies the complete asset list and each uploaded SHA-256 digest before publication. Published releases are immutable in the repository settings.

These development packages do **not** have Windows Authenticode or Apple Developer ID signatures. They are identified as prereleases, and macOS assets include `unsigned` in the filename. Use a protected `vX.Y.Z` tag for a signed and notarized stable release once signing credentials are configured. [Development releases](https://github.com/crdffrance/KyberVault/releases)

Verify a downloaded development package with `sha256sum --check SHA256SUMS` and `gh attestation verify FILE --repo crdffrance/KyberVault --signer-workflow crdffrance/KyberVault/.github/workflows/ci.yml --source-ref refs/heads/main`.

## Publish a version

After configuring the signing environments below, push a protected `vX.Y.Z` tag pointing to a verified commit on `main`. For example, to publish `v1.2.3` from the current `origin/main`, run these commands as a release maintainer.

```sh
git fetch origin main
git tag -a v1.2.3 origin/main -m 'KyberVault v1.2.3'
git push origin refs/tags/v1.2.3
```

The **Signed release** workflow checks the signing settings before running the native builds. It publishes only after all signatures, notarization, attestations and uploaded checksums have been verified or generated as applicable. To restart the workflow for an existing tag that includes it, run `gh workflow run release.yml --ref v1.2.3`. [GitHub CLI reference](https://cli.github.com/manual/gh_workflow_run)

## Repository settings

- Protect `main` and require the four CI checks. Enable release immutability. Enable two repository rulesets matching `v*` tags. The first restricts tag creation to release maintainers. The second blocks tag updates and deletions. Leave the bypass list empty for the second ruleset.
- Create the GitHub environments `release-windows`, `release-macos`, and `release`. Restrict each to `v*` tags. Pull request and test workflows use read-only tokens and do not request these environments.
- Before creating a `vX.Y.Z` tag from `main`, verify that the vault can be restored on the target systems and run the interface checks that require a desktop. The workflow verifies tag protection and confirms that the commit is in the history of `main`, then builds and tests packages on native runners.

## Windows signing

Set up Azure Artifact Signing with a Public Trust profile. For the Microsoft Entra application, authorize the OIDC subject `repo:crdffrance/KyberVault:environment:release-windows` and assign it the **Artifact Signing Certificate Profile Signer** role on the profile. Store the following settings as variables in `release-windows`. [Azure Artifact Signing setup](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart)

| Variable | Value |
|---|---|
| `AZURE_CLIENT_ID` | Microsoft Entra application ID |
| `AZURE_TENANT_ID` | Microsoft Entra tenant ID |
| `AZURE_SUBSCRIPTION_ID` | Azure subscription ID |
| `AZURE_SIGNING_ENDPOINT` | Regional URL for the Artifact Signing account |
| `AZURE_SIGNING_ACCOUNT` | Artifact Signing account name |
| `AZURE_SIGNING_PROFILE` | Public Trust certificate profile name |

The workflow verifies the Authenticode signature and the timestamp certificate. [GitHub integration and OIDC](https://github.com/Azure/artifact-signing-action)

## macOS signing

Obtain a Developer ID Application certificate and an App Store Connect team API key that can be used for notarization. Configure `release-macos` with the following variables and secrets. [Developer ID certificates](https://developer.apple.com/developer-id/)

| Type | Name | Value |
|---|---|---|
| Secret | `APPLE_CERT_P12_BASE64` | Single-line Base64 encoding of the `.p12` export containing the certificate and private key |
| Secret | `APPLE_CERT_PASSWORD` | Password for the `.p12` file |
| Variable | `APPLE_SIGN_IDENTITY` | SHA-1 fingerprint of the Developer ID Application certificate shown by `security find-identity -v -p codesigning` |
| Secret | `APPLE_NOTARY_KEY_BASE64` | Single-line Base64 encoding of the App Store Connect `.p8` key |
| Variable | `APPLE_NOTARY_KEY_ID` | App Store Connect key ID |
| Variable | `APPLE_NOTARY_ISSUER_ID` | App Store Connect issuer ID |

The workflow uses a temporary keychain to sign the application with the Hardened Runtime and sign the DMG. It then verifies the notarization ticket stapled to the DMG and runs a Gatekeeper assessment. [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)

## Verify a release

The workflow generates `SHA256SUMS` and GitHub’s signed provenance attestations for all release files, including the two Linux packages. It compares GitHub’s SHA-256 digests with the local files before publishing the draft. A rerun can resume uploading those files while the release is still a draft. Use a new version tag to supersede a published release. [GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)

```sh
sha256sum --check SHA256SUMS
gh attestation verify KyberVault-vX.Y.Z-linux-amd64.deb --repo crdffrance/KyberVault \
  --signer-workflow crdffrance/KyberVault/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
```
