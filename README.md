# CRDF KyberVault

[CRDF Labs](https://www.crdf.fr/) · [Download from GitHub Releases](https://github.com/crdffrance/KyberVault/releases) · [Security white paper](docs/SECURITY_WHITEPAPER.md) · [Français](README.fr.md) · [Build status](https://github.com/crdffrance/KyberVault/actions)

CRDF KyberVault encrypts files and folders locally. The initial targets are Windows 11 x64, macOS 15 and later on Intel and Apple Silicon, and Ubuntu 24.04 x64. Encryption and decryption work offline; update checks contact GitHub Releases.

## Download

The stable release [v0.1.4](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.4) adds random vault names, disk space checks and local diagnostics. The vault format is unchanged. Choose your package under **Assets** and test a restore before deleting any originals. See the [v0.1.3 security review](docs/SECURITY_REVIEW_V0.1.3.md) and [compatibility tests](docs/TESTING.md). Each successful push to `main` also publishes a development prerelease with tested packages, SHA-256 checksums, a CycloneDX dependency inventory and GitHub provenance attestations.

Alpha, Beta and Stable releases stay on numbered update channels; they do not automatically switch to `main` development builds. Alpha and beta installations can update to this stable release from their existing channels. **If you run v0.1.1-alpha.5, choose Updates twice:** install the signed [v0.1.1-alpha.6 bridge](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.1-alpha.6), restart, then install [v0.1.4](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.4). The old alpha.5 updater cannot recognize beta or stable tags directly. Manual installation of v0.1.4 remains an alternative. Protected `vX.Y.Z-alpha.N`, `vX.Y.Z-beta.N`, and `vX.Y.Z` tags publish alpha, beta, and stable versions respectively.

| System | `v0.1.4` asset |
|---|---|
| Windows 11 x64 | `KyberVault-v0.1.4-windows-amd64.exe` |
| macOS 15+, Intel | `KyberVault-v0.1.4-macos-amd64-unsigned.tar.gz` |
| macOS 15+, Apple Silicon | `KyberVault-v0.1.4-macos-arm64-unsigned.tar.gz` |
| Ubuntu 24.04 x64 | `KyberVault-v0.1.4-linux-amd64.deb` or `.tar.gz` |

These builds are **not signed with Windows or Apple developer certificates**, and macOS builds are **not notarized**. Their macOS app bundles have internally valid ad-hoc signatures, but Gatekeeper still requires a deliberate user override. Verify the SHA-256 checksums and [build provenance and installation guidance](packaging/README.md) before use.

## Automatic updates

By default, CRDF KyberVault checks GitHub Releases after startup. **Settings → Channel** lets numbered releases choose Stable (stable only), Beta (beta and stable), or Alpha (alpha, beta and stable). The initial choice matches the installed release. Only versions newer than the installed version are offered; selecting Alpha cannot roll back a beta or stable build. Development `main` builds stay on their own channel and require manual installation to switch to or from a numbered release. Turn off **Settings → Check when the app opens** to disable the startup network check. You can still check manually with **Updates** in the window header or **Updates → Check for updates** in the menu bar. On macOS, the menu bar is at the top of the screen, outside the app window. Installation starts only after you choose **Install**. The app verifies an ML-DSA-65 signature over the release manifest, checks the downloaded package's SHA-256 digest and size, then checks them again before replacing the installed application. Unsigned releases are ignored. Update checks never upload your vaults or keys.

Windows replaces the standalone `.exe`; macOS replaces `KyberVault.app` and verifies its bundle signature; Linux updates a portable binary or invokes the system's `pkexec`/`dpkg` flow for a `.deb` installation. For Debian packages, the privileged installer first verifies a root-private copy of the signed package bytes, then passes that copy to `dpkg`. The installation location must be writable, or the system must grant the required package-manager permission. The update signature is independent of Apple Developer ID and Windows Authenticode, so operating-system trust warnings can still appear. [Updater key setup and limitations](packaging/README.md#automatic-update-signing)

If an older build shows **`update check failed: release list exceeds its size limit`**, install [main-b87bb71](https://github.com/crdffrance/KyberVault/releases/tag/main-b87bb71c07f8efb2f10dda7c7989916398054a77) or a newer `main` prerelease manually. The affected updater cannot discover its own fix. Choose the package for your system, verify it, and replace the old application; your vault and key-backup files do not need to be recreated. The corrected checker reads the 30 most recent GitHub releases in bounded pages of 10 and still requires a valid signed update manifest. [Manual installation and verification](packaging/README.md#recovering-from-an-update-check-error)

## Screenshots

These v0.1.4 screenshots use sample files, keys and transfer figures. The speeds are illustrative.

**One workspace for files, folders, and encrypted archives.**

![CRDF KyberVault welcome screen with the version, Updates, Settings and About buttons, and file and folder selection](docs/screenshots/home-en.png)

**Choose your language, appearance, notifications and update channel in Settings.**

![CRDF KyberVault Settings dialog with language, appearance, Stable update channel and the default-enabled startup update checkbox](docs/screenshots/settings-en.png)

**Post-quantum encryption with the optional Parano cascade and archive options.**

![CRDF KyberVault encrypting a file and folder with a post-quantum key, Parano mode and vault-size rounding](docs/screenshots/encrypt-parano-en.png)

**Archive options let you randomize the vault name, compress the contents, split the vault and add recovery data.**

![Archive options with a randomized name and split Ultra Parano vault](docs/screenshots/encrypt-ultra-en.png)

**A single file keeps its name in the suggested vault path; passphrase mode offers both cascades and an optional keyfile.**

![CRDF KyberVault showing passphrase protection, Parano and Ultra Parano options, and the suggested Annual report.pdf.tar.age vault name](docs/screenshots/encrypt-passphrase-en.png)

**Decryption appears automatically when an encrypted archive is selected, including its signature check.**

![CRDF KyberVault showing the decryption form and unsigned-vault confirmation for an encrypted archive](docs/screenshots/decrypt-en.png)

<details>
<summary>See the dark mode completion summary and a sample diagnostic report</summary>

![Encryption summary with elapsed time, average throughput, vault size and net savings](docs/screenshots/completion-en.png)

![Local disk space diagnostic preview before export](docs/screenshots/diagnostic-en.png)

</details>

## Use KyberVault

Drop files and folders into the window or select them with the file pickers. CRDF KyberVault offers **Encrypt** for a batch of files or folders and **Decrypt** when it recognizes a vault. Archive creation is automatic: files, folders, and binary executables are combined into one encrypted vault without a separate archive switch. The vault preserves the directory structure and empty folders. On Unix systems, restored executables retain an owner-only execute permission. Symlinks and special files are not included.

With one selected item, the suggested vault name follows that file or folder: `report.pdf` becomes `report.pdf.tar.age`, `report.pdf.tar.age.pgp` in Parano mode, or `report.pdf.tar.age.pgp.ascon` in Ultra Parano mode. Multiple items use `Archive` as the suggested name. You can edit the destination before encryption. The current version appears in the window header; click **About** there for the full version and build number. The same dialog is available from **Help → About KyberVault** in the menu bar. Open **Settings** in the header or **Settings → Preferences** in the menu bar to choose English or French, follow the system light/dark appearance or override it, choose the signed update channel, and control the startup update check. Changes are saved for the next launch.

During encryption, decryption, and generation of recovery data, the status area shows processed data, progress, transfer speed and an estimated time left. The final integrity check is shown separately because its duration cannot be predicted from the byte count.

### New in v0.1.4

- **Vault name** — Enable **Archive options → Random vault name** to hide the original name. The extension and approximate size remain visible. Original names are preserved inside the vault. Uncheck the option to restore the suggested name or use **Edit** to enter a custom one. It stays enabled for the session and generates a new name after you clear the selection.
- **Clipboard** — When you use a passphrase **Copy** button, KyberVault tries to clear the active text after 30 seconds or on normal window close if it still matches. Copying again restarts the timer. Public keys, manual copies from a field and clipboard history are outside this mechanism.
- **Progress** — The Windows taskbar and macOS Dock also show progress when the percentage is known. A successful operation shows elapsed time, average input rate over the entire operation and output size. Net savings, when shown, compare the complete vault including padding and recovery data against the source bytes.
- **Notifications** — Enabled by default, these report successful or failed encryption and decryption without file names. You can turn them off in **Settings**. Your system may ask for permission or limit delivery.
- **Shortcuts** — Open a file with `Ctrl+O`, add a folder with `Ctrl+Shift+O` and open preferences with `Ctrl+,`. On macOS, use `⌘` in place of `Ctrl`.
- **Disk space** — KyberVault estimates a minimum on the destination volume before encryption, then checks space for recovery data and for each file during restoration. Compressed data can require considerably more than the minimum. The check cannot reserve space and some volumes cannot report available bytes.
- **Local diagnostics** — After a failure, choose **Diagnostics…**, review the preview and select **Export…** to choose a folder. The JSON file contains version, system, architecture, operation, phase, error category and sometimes a progress percentage. It excludes names, paths, raw messages and secrets. Nothing is sent automatically.

### Protection modes

| Protection | Cascade | What you need to open the vault | Format |
|---|---|---|---|
| Post-quantum key (default) | Standard | The hybrid ML-KEM-768 + X25519 age private key | `.tar.age` |
| Passphrase | Standard | The passphrase chosen during encryption | `.tar.age` |
| Post-quantum key | Parano | The hybrid private key and the passphrase generated for this vault | `.tar.age.pgp` |
| Passphrase | Parano | The passphrase chosen during encryption | `.tar.age.pgp` |
| Post-quantum key | Ultra Parano | The hybrid private key and the passphrase generated for this vault | `.tar.age.pgp.ascon` |
| Passphrase | Ultra Parano | The passphrase chosen during encryption | `.tar.age.pgp.ascon` |

Choose **Post-quantum key** or **Passphrase**, then optionally check **Parano mode** for two cipher families or **Ultra Parano mode** for three. The two checkboxes are mutually exclusive. In key mode, select the recipient’s public key. You can add a distinct post-quantum recovery key kept offline; either private key can open the vault. Parano and Ultra Parano then require an additional generated vault passphrase. In passphrase mode, KyberVault proposes a generated ten-word phrase; choose 8–24 words, or enter and confirm your own phrase. That same phrase unlocks every layer of the selected cascade. When opening a Parano vault, select a private key only if one was used to create it.

**Optional keyfile** adds a second factor to passphrase-only vaults, including Parano and Ultra Parano. Create a 256-bit `.kvkey` file in the interface, keep a separate backup, and select it before encrypting. The vault header tells the restore form when to request it. Both the exact keyfile and passphrase are required; losing either prevents restoration. A keyfile cannot be added to public-key protection.

**Compress before encryption** uses DEFLATE on the TAR archive. It helps repetitive data and can save storage, but already compressed files may not shrink. Compression can reveal approximate relationships between input sizes; avoid combining secrets with attacker-controlled text in one compressed vault. The decompressed stream has a size limit and still undergoes full authentication before publication. Old uncompressed vaults remain readable.

**Parts** writes a `.kvparts` directory containing numbered ciphertext parts and a manifest. Choose 1 or 4 GiB parts; drop the entire `.kvparts` directory back into KyberVault to restore without first assembling a second ciphertext copy. Keep every part and the manifest together. **Error correction** adds Reed–Solomon data inside that directory, using two parity shards for each 32 data shards (about 6.3% extra storage). It can repair up to two damaged 64 KiB shards in each 2 MiB stripe when the parts retain their lengths. It cannot repair arbitrary loss of entire large parts. Repaired ciphertext is decrypted and authenticated normally; corrupted content is never published. Generating and reading correction data costs extra time and disk space. A detached `.sig` remains beside the whole `.kvparts` directory.

Restoration creates the plaintext in a private temporary directory on the destination volume and publishes it only after verification. A 400 GiB vault therefore needs roughly the restored files’ size in free space on that volume, in addition to the stored vault and any recovery data. The split format saves the separate ciphertext reassembly step; it does not remove this plaintext space requirement. If a large restore fails, retain the original vault and the temporary-space details for diagnosis.

**Round vault size** adds authenticated zero padding inside the encrypted stream. Small archives are rounded to 64 KiB, medium ones to 1 MiB, and large ones to 16 MiB boundaries. The encrypted file still reveals an approximate size, and this option uses more storage.

Passphrase-only vaults, including passphrase Parano and Ultra Parano vaults, do not use the post-quantum public-key mechanism. Their resistance to guessing depends on the passphrase and any optional keyfile; prefer the generated ten-word phrase or longer. Additional cipher layers do not add entropy to a weak or reused phrase. Keep the private-key backup and its passphrase separately when using key protection, and test a full restore before relying on a vault. Never delete the original files until you have confirmed recovery.

Use the **Keys** menu to create a post-quantum key, back up the private identity in an age file protected by its own passphrase, and share the public key. Verify the recipient’s public-key fingerprint through a trusted channel. To restore a Parano or Ultra Parano vault from a private-key backup, keep its passphrase and the vault passphrase separately.

For a shared vault, **Keys → Create a signing key** creates a separate ML-DSA-65 signing key backup and public key. **File → Sign a vault** accepts a vault file or `.kvparts` directory and writes a detached `.sig` beside it. Send the vault and its `.sig`, and give the recipient the signing public key through a trusted channel. When the `.sig` file is present, KyberVault requires that trusted public key and verifies the signature before publishing restored files. Opening an unsigned vault now requires an explicit acknowledgement that no signature is expected. If you expected a signature and the `.sig` file is missing, stop: a sender's signature cannot be inferred from the encrypted vault alone. Signatures establish who signed the ciphertext; they do not encrypt it.

To restore, open one vault or drop it into the same window. KyberVault checks its header, asks for the required secrets, and suggests a new destination folder.

The interface follows the system language on first launch. It uses French on a French-language system and English otherwise. Use the **Language / Langue** menu to choose French or English. KyberVault remembers that choice for future launches. Switching languages keeps the selected recovery key and vault-size rounding; decryption passphrases must be entered again.

## Formats

- age streams the TAR through ChaCha20-Poly1305 using a randomly generated 128-bit file key. Passphrase vaults and key backups use scrypt with `logN=18`, which is also the maximum accepted when opening them. [age specification](https://c2sp.org/age)
- **Parano** adds a binary OpenPGP layer with an independent AES-256-GCM session key. Argon2id protects that key with 64 MiB, three passes, and four lanes. The profile uses SKESK v6 and SEIPD v2 with 64 KiB chunks and a binary literal packet. The ten words of the generated passphrase are independently sampled from the 7,776-word EFF list. [OpenPGP RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html) · [Word-list attribution](NOTICE)
- **Ultra Parano** wraps the Parano vault in authenticated 64 KiB Ascon-128a v1.2 frames. A separate Argon2id derivation uses a new random salt, 64 MiB, three passes, and four lanes. Its authenticated final frame detects truncation and trailing bytes. The three cipher families are ChaCha20-Poly1305, AES-256-GCM, and Ascon-128a; the hybrid ML-KEM-768 + X25519 recipient is used only when key protection is selected. CIRCL's Ascon-128a v1.2 is distinct from the later NIST SP 800-232 Ascon-AEAD128 format, and this outer layer has a 128-bit key. Cascading layers increases complexity; it is not a substitute for an independent cryptographic review. [CIRCL Ascon package](https://pkg.go.dev/github.com/cloudflare/circl/cipher/ascon)
- Optional detached signatures use Go's ML-DSA-65 implementation over SHA-512 of the complete encrypted vault, with the application context `KyberVault archive SHA-512 v1`. The private signing seed is stored in a separate passphrase-protected age backup. `.sig` is a KyberVault format, not a generic OpenPGP signature.
- To recover an uncompressed, unsplit archive without a keyfile outside KyberVault, open a `.tar.age` vault with age 1.4 and extract the TAR. For Parano, first open the wrapper with an OpenPGP implementation that supports RFC 9580, GCM, and Argon2id, then use age and tar. Ultra Parano adds a KyberVault-specific Ascon framing layer that must be removed before the OpenPGP layer; age or OpenPGP alone cannot open it. Compressed payloads, split vaults, and keyfile-protected vaults need their documented KyberVault framing to be handled first. A private-key backup stores a standard age identity in a passphrase-protected age file.

The threat model covers copying and tampering with the vault. The device, its active session, and the verification of the public key are trusted. Results are published to a new destination after integrity checks complete. An abrupt shutdown may leave a private `.kybervault-*` temporary directory in the destination folder. [Security white paper and source-review limitations](docs/SECURITY_WHITEPAPER.md)

[Archive option format and recovery layout](docs/ARCHIVE_FORMAT.md)

## Develop

With Go 1.27.5 and the C toolchain for Fyne installed for your platform, run the tests and launch the app from the repository root. [Fyne prerequisites](https://docs.fyne.io/started/quick/)

```sh
go test -mod=readonly ./...
go run -mod=readonly ./cmd/kybervault
```

The engine and interface can be tested independently. The `docscreenshot` test renders all sixteen documentation captures from the real Fyne interface with sample data; on pull requests, Linux CI uploads them as the `documentation-screenshots` artifact for review. The release guide covers native packages, signing, and attestations. [Build and release guide](packaging/README.md)

Every pull request and push to `main` runs uncached encryption/decryption tests on Windows, macOS Intel, macOS Apple Silicon, and Linux. The end-to-end tests cover all six protection and cascade combinations with mixed files, folders, empty and binary files, executable permissions, and size padding. Additional scenarios reject incorrect credentials, altered ciphertext, cancellation, and existing destinations; they also restore a signed Parano vault through its recovery key. Linux runs the suite under the race detector, and a weekly job fuzzes archive paths and encrypted headers. [CI workflow](.github/workflows/ci.yml) · [Fuzz workflow](.github/workflows/fuzz.yml)

Every GitHub Actions job starts with [StepSecurity Harden-Runner](https://github.com/step-security/harden-runner) Community in audit mode. It monitors CI network and runtime activity on GitHub-hosted runners; it does not change the application's encryption or replace independent review. The action is pinned to a commit, and its insights appear in job summaries.

[Automated test matrix, local commands, and remaining platform checks](docs/TESTING.md)

The source code is licensed under Apache-2.0. The word-list attribution is in `NOTICE`. [License](LICENSE) · [Attribution](NOTICE)
