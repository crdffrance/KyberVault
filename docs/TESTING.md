# Automated testing

[English](TESTING.md) · [Français](TESTING.fr.md) · [CI workflow](../.github/workflows/ci.yml)

Every pull request, push to `main`, and numbered release build runs the Go test suite without cached test results on Windows x64, macOS Intel, macOS Apple Silicon, and Linux x64. Publication depends on successful native jobs. Linux also runs the suite with the race detector. A separate [weekly fuzz workflow](../.github/workflows/fuzz.yml) exercises archive paths, OpenPGP headers, and Ultra Parano headers.

## Encryption and restoration matrix

| Scenario | Automated check |
|---|---|
| Passphrase or post-quantum key, each with standard, Parano, and Ultra Parano encryption: encrypt → inspect → decrypt | `TestEndToEndArchiveMatrix` compares the complete restored tree and file bytes in all six combinations. |
| Passphrase Parano and Ultra Parano with an incorrect phrase or an incorrectly selected key | `TestPassphraseCascadesRoundTripWithoutPrivateKey` requires failed attempts to leave no output, then restores with the phrase alone. |
| Mixed folders, Unicode names, empty files and folders, binary files, executable permission, size padding | The same matrix tests each mode with these inputs. |
| Wrong vault phrase, wrong private-key backup phrase, and wrong private key | `TestEndToEndRejectsWrongCredentials` requires an error and no restored output, then confirms valid credentials still work. |
| Ciphertext changed in the middle or extended at the end, cancellation during verification, occupied destination | `TestEndToEndDecryptIsAtomic` requires an error, preserves an existing destination, and checks that no temporary output remains. |
| Signed Parano vault with a recovery recipient and size padding | `TestEndToEndSignedParanoRecovery` restores using the recovery key and trusted signing key. |
| Ultra Parano altered final tag | `TestUltraParanoRejectsTamperAtomically` requires a failed restore and no published output. The envelope tests also reject wrong phrases, damaged frames, truncation, and appended bytes. |
| DEFLATE payloads in all six protection combinations, including size padding | `TestCompressedArchiveModes` encrypts, inspects, restores, and compares file bytes in every mode. |
| Split ciphertext, with and without recovery data | `TestSplitRecoveryRepairsTwoShardsAndRejectsThree` restores after one or two corrupted shards, rejects three damaged shards in a stripe without publishing output; `TestSplitMissingPartAndRecoveryMetadataFailAtomically` rejects missing parts and altered recovery headers; `TestSplitWithoutRecoveryAndSparseSize` checks compressed split restoration and a sparse source larger than 4 GiB. |
| Generated keyfile as an additional factor | `TestKeyfileIsRequiredWithPassphraseAcrossModes` exercises standard, Parano, and Ultra Parano passphrase vaults; missing or wrong factors must fail atomically. |
| Archive controls in the graphical interface | GUI tests check split bundle recognition, output suffixes, option combinations, and the required keyfile prompt on restoration. |
| Recovery sidecar after a parts-directory name swap | `TestRecoverySidecarStaysWithPinnedPartsDirectory` checks that repair data comes from the same pinned directory as the parts. |
| Secret cleanup on failed or canceled tasks | `TestFailedRestoreClearsEnteredPassphrases` checks both password fields after a failed restore; `TestOperationCleanupRunsOnFailureAndCancellation` exercises terminal callbacks; `TestCanceledParanoDialogDiscardsGeneratedPhrase` checks dialog abandonment. |
| Debian package handoff | `TestDebianInstallerChecksPrivateCopyBeforeInvokingPackageManager` checks that a changed package never reaches a dummy installer and that the private copy is removed. It does not invoke `pkexec` or `dpkg`. |

## v0.1.4 checks

- `TestReleasedVaultCompatibility` restores 14 frozen synthetic vaults from all six alphas, both betas and stable releases v0.1.1 through v0.1.3. They cover all six protection and cascade combinations. Identities and keyfiles under `internal/vault/testdata/compat` are public test data. Never reuse them.
- `TestDestinationSpace*` covers 400 GiB arithmetic, overflow, unavailable disk statistics, low space before and during restoration, compressed data, recovery and temporary cleanup.
- The **Copy** button tests use a simulated clock to check 30-second expiration, repeated copies and replacement text. Random names are tested across language changes, suffix changes and manual naming.
- Desktop tests cover summaries, shortcuts, notification settings and privacy, progress transitions, and exact agreement between the preview and exported JSON. Notification delivery and native progress bars still need observation on real desktops.

Other tests cover the GUI's mode selection and archive recognition, detached-signature failures, unsafe TAR entries, damaged final authentication tags, OpenPGP profile validation, update signatures, and progress calculations. These are regression checks for the specified cases; they cannot establish that every possible input or operating-system condition is safe.

Linux CI also runs `TestLargeVaultRoundTrip`. It encrypts and restores 5 GiB plus 137 bytes in Ultra Parano with compression and size padding, then compares the SHA-256 digests of the full files. To reproduce it on Linux or macOS with at least 6 GiB free, run `KYBERVAULT_LARGE_TEST=1 go test -count=1 -run '^TestLargeVaultRoundTrip$' ./internal/vault`. The 400 GiB checks cover arithmetic. Reproducing the reported 400 GiB failure still requires the exact error and available space.

`TestReleaseListPaginatesBeyondFormerTotalSizeLimit` serves a GitHub-style release list larger than the former 128 KiB total limit. It checks that the updater reads the later page instead of failing before manifest verification. Separate tests check signed manifests, release-channel ordering, and changed update packages.

## Run locally

Install Go 1.27.5 and the [Fyne prerequisites](https://docs.fyne.io/started/quick/) for your platform. From the repository root:

```sh
go vet -mod=readonly -trimpath ./...
go test -mod=readonly -trimpath -count=1 ./...
```

On Linux, run the race detector as CI does:

```sh
go test -mod=readonly -race -count=1 ./...
```

The documentation images are generated by a headless Fyne test with sample files and a sample public key. The sixteen images show `v0.1.4` with simulated summary metrics and a sample diagnostic report. Regenerate them with this command.

```sh
KYBERVAULT_SCREENSHOT_DIR=/tmp/kybervault-screenshots go test -mod=readonly -tags docscreenshot ./cmd/kybervault -run '^TestDocumentationScreenshots$' -count=1
```

CI uploads the `documentation-screenshots` artifact on pull requests. Review the rendered images before committing them to `docs/screenshots/`.

System trust prompts, macOS Gatekeeper policy, a real Debian polkit authorization and installation, installation permissions, and real user interactions still require platform testing. [Build and release guide](../packaging/README.md)
