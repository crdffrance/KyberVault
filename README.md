# KyberVault

[Français](README.fr.md) · [Releases](https://github.com/crdffrance/KyberVault/releases) · [GitHub Actions](https://github.com/crdffrance/KyberVault/actions)

KyberVault encrypts files and folders in an offline desktop application. The initial targets are Windows 11 x64, macOS 15 and later on Intel and Apple Silicon, and Ubuntu 24.04 x64.

## Use KyberVault

Drop files and folders into the window or select them with the file pickers. KyberVault offers **Encrypt** for a batch of files or folders and **Decrypt** when it recognizes a vault. A batch can contain both files and folders. The vault preserves the directory structure and empty folders.

| Mode | What you need to open the vault | Format |
|---|---|---|
| Post-quantum key (default) | The hybrid ML-KEM-768 + X25519 age private key | `.tar.age` |
| Passphrase | The passphrase chosen during encryption | `.tar.age` |
| Parano | The hybrid private key and the passphrase generated for this vault | `.tar.age.pgp` |

In **Post-quantum key** mode, select the recipient’s public key. Enable **Parano mode** there to add a layer protected by an independent passphrase. In **Passphrase** mode, enter and confirm the phrase you will use to open the vault, or let KyberVault generate one.

Use the **Keys** menu to create a post-quantum key, back up the private identity in an age file protected by its own passphrase, and share the public key. Verify the recipient’s public-key fingerprint through a trusted channel. To restore a Parano vault from a private-key backup, keep its passphrase and the vault passphrase separately.

To restore, open one vault or drop it into the same window. KyberVault checks its header, asks for the required secrets, and suggests a new destination folder.

The interface follows the system language on first launch. It uses French on a French-language system and English otherwise. Use the **Language / Langue** menu to choose French or English. KyberVault remembers that choice for future launches.

## Formats

- age streams the TAR through ChaCha20-Poly1305 using a randomly generated 128-bit file key. Passphrase vaults and key backups use scrypt with `logN=18`, which is also the maximum accepted when opening them. [age specification](https://c2sp.org/age)
- **Parano** adds a binary OpenPGP layer with an independent AES-256-GCM session key. Argon2id protects that key with 64 MiB, three passes, and four lanes. The profile uses SKESK v6 and SEIPD v2 with 64 KiB chunks and a binary literal packet. The ten words of the generated passphrase are independently sampled from the 7,776-word EFF list. [OpenPGP RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html) · [Word-list attribution](NOTICE)
- To recover an archive outside KyberVault, open a `.tar.age` vault with age 1.4 and extract the TAR. For Parano, first open the wrapper with an OpenPGP implementation that supports RFC 9580, GCM, and Argon2id, then use age and tar. A private-key backup stores a standard age identity in a passphrase-protected age file.

The threat model covers copying and tampering with the vault. The device, its active session, and the verification of the public key are trusted. Results are published to a new destination after integrity checks complete. An abrupt shutdown may leave a private `.kybervault-*` temporary directory in the destination folder.

## Develop

With Go 1.27.4 and the C toolchain for Fyne installed for your platform, run the tests and launch the app from the repository root. [Fyne prerequisites](https://docs.fyne.io/started/quick/)

```sh
go test -mod=readonly ./...
go run -mod=readonly ./cmd/kybervault
```

The engine and interface can be tested independently. The release guide covers native packages, signing, and attestations. [Build and release guide](packaging/README.md)

The source code is licensed under Apache-2.0. The word-list attribution is in `NOTICE`. [License](LICENSE) · [Attribution](NOTICE)
