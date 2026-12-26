# CRDF KyberVault security white paper

**Status:** beta software. **Last source review:** 5 December 2026, source commit `a891fc5411dbbbe05948e0c59b4dfc37ae58a795`. [Français](SECURITY_WHITEPAPER.fr.md) · [Security policy](../SECURITY.md) · [Test matrix](TESTING.md)

[Security review for v0.1.3](SECURITY_REVIEW_V0.1.3.md)

This document describes the security properties KyberVault is designed to provide, the boundaries of those properties, and the evidence available so far. It is not a certification or a claim that the software is perfectly secure. The cited review inspected source; an independent external cryptographic audit has not been performed.

## Security goal and threat model

KyberVault protects the contents and directory structure of files and folders against someone who obtains a copy of a vault but lacks its required credentials. It rejects modified or truncated encrypted content before publishing restored files. A separate, optional signature lets a recipient verify who signed the encrypted vault when the recipient already trusts the signer's public key.

The local machine, its operating system, and the active user session are trusted. A process with control of the same session, an administrator, malware, a debugger with sufficient privileges, a compromised build or signing environment, or a maliciously substituted public key can defeat guarantees that file encryption alone cannot provide. Vault size, file names outside the vault, timestamps, the existence of split parts and update activity can remain visible. KyberVault does not securely delete originals, guarantee secrecy from swap or hibernation, or guarantee recovery after loss of every credential.

## Cryptographic construction

| Protection selected | Credential and key establishment | Authenticated content layers |
| --- | --- | --- |
| Post-quantum key | age native hybrid ML-KEM-768 + X25519 recipient | age ChaCha20-Poly1305 stream |
| Passphrase | age scrypt recipient, `logN=18` | age ChaCha20-Poly1305 stream |
| Either with Parano | Same selected age recipient, plus vault passphrase | age, then OpenPGP AES-256-GCM |
| Either with Ultra Parano | Same selected age recipient, plus vault passphrase | age, then OpenPGP AES-256-GCM, then Ascon-128a v1.2 |

age generates a fresh **128-bit file key** for each vault and wraps it for the selected recipient. Its payload uses a fresh nonce and authenticated 64 KiB ChaCha20-Poly1305 chunks. The age format's 256-bit derived payload key must not be confused with a 256-bit random file key. See the [age format specification](https://c2sp.org/age@v1.1.0) and [age's native hybrid recipient documentation](https://pkg.go.dev/filippo.io/age). ML-KEM is standardized in [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final); use of a standardized component does not certify the complete application.

Passphrase-only protection **does not use a post-quantum public key**. Its strength depends on the phrase's entropy. The default generated ten-word phrase samples independently from a 7,776-word list, for about 129 bits of entropy if the phrase is generated and preserved correctly. A weak, reused or exposed phrase can be guessed offline despite scrypt, Parano or Ultra Parano. A generated 256-bit `.kvkey` file is an optional additional factor for passphrase-only vaults. HMAC-SHA-256 combines its exact contents with the phrase before any recipient or cascade layer; both factors are needed to open the vault.

Parano uses a fixed RFC 9580 OpenPGP profile: Argon2id with 64 MiB, three passes and four lanes, a randomly generated AES-256-GCM session key, and authenticated 64 KiB chunks. Ultra Parano adds independent Ascon framing and an authenticated final frame. Its Ascon-128a v1.2 implementation is **not** the byte-compatible [NIST SP 800-232 Ascon-AEAD128](https://csrc.nist.gov/pubs/sp/800/232/final) format. The third cipher family has a 128-bit key. Cascading algorithms adds implementation complexity and does not add entropy to a weak passphrase. In passphrase-only cascades, the same phrase is reused across the age and outer derivations; the practical cost of an offline guess through the outer layer remains an explicitly unresolved review question. Use the generated phrase or a keyfile, and do not infer a quantitative security gain from cascade count alone.

## Archive and restoration integrity

KyberVault streams selected regular files and directories into TAR, with optional compression and approximate size padding. Symlinks and special files are excluded. Split vaults have bounded manifests and part sizes. Reed–Solomon repair data can correct limited storage damage but is not a signature and is not trusted as plaintext authority. The repaired ciphertext is still authenticated by every encryption layer.

Restoration uses a private temporary directory on the destination volume. It rejects unsafe paths, links, unsupported TAR entry types, collisions, damaged layers and missing required signatures. It publishes the new destination only after the encrypted streams are finalized and any required signature has been checked. A crash can leave a private temporary directory. A large restore needs roughly the plaintext output size in free space on the destination volume; the exact cause of the previously reported 400 GiB failure remains unknown without its error message.

## Signatures and updates

A detached `.sig` signs a digest of the encrypted vault using ML-DSA-65 with a KyberVault-specific context. ML-DSA is specified in [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The signer's public key must be obtained and fingerprint-checked through an independent trusted channel. If a signature is expected but the `.sig` file is removed, an unsigned vault cannot prove that a signature used to exist. The GUI asks for explicit acknowledgement before opening an unsigned vault; users must retain their expectation of a signature.

The updater pins a distinct ML-DSA-65 public key. It checks a signed release manifest, release channel and version, package name and platform, then size and SHA-256 before installation. On Linux Debian, the privileged installer copies the package from standard input into a root-private directory and verifies that copy against the signed digest and size before `dpkg` reads it. This closes the user-owned pathname reuse visible in the reviewed source. The privileged `pkexec`/`dpkg` flow still needs a representative Linux integration test with the real local polkit policy. GitHub provenance and checksums help identify a build, but current Windows and macOS binaries have no paid developer code signature and macOS bundles are not notarized. [Release and installation details](../packaging/README.md).

## Secret lifetime and local storage

Password widgets are cleared when their dialogs close. Restoration fields now clear after success, failure and cancellation; generated Parano phrases are discarded when the user abandons the dialog or the task ends. Mutable keyfile and signing-seed buffers are zeroed as far as Go permits. Ultra Parano now wipes each consumed plaintext frame and its buffered plaintext on success, authentication failure or cancellation. Its frame buffers and short-lived Argon2id input and key copies request an OS memory lock on Linux, macOS and Windows. Mutable phrase and key copies in Parano, keyfile handling and private-key backups request the same protection. Failed lock requests do not disable encryption, and the buffers are still wiped. On Linux, startup requests zero core-dump limits and disables ordinary process dumpability; on macOS, it requests zero core-dump limits. These requests are best effort. Windows has no equivalent process-wide dump guard in this release.

Starting with v0.1.4, passphrase copy buttons trigger conditional cleanup of active clipboard text after 30 seconds or on normal window close. Comparison and clearing depend on the operating system. History and device synchronization may retain copies. Optional random vault names hide the source name outside the vault. The suffix and approximate size remain visible. JSON diagnostics use predefined fields and exclude raw errors. The report stays local unless the user shares it.

**No complete RAM erasure claim is possible.** The OS can deny memory locking. Go strings are immutable, and Fyne widgets, cryptographic libraries, the garbage collector, the OS clipboard, swap and hibernation can retain copies. An explicitly copied phrase may persist in clipboard history. Process limits do not protect against a privileged debugger or a compromised active session. Store backups and keyfiles separately; lock and protect the device; use full-disk encryption if local data exposure matters.

## Evidence and remaining work

A [source-only standard review](SECURITY_REVIEW_2026-12-05.md) of 32 security paths found 29 covered paths, two independently reviewed hypotheses requiring isolated validation, and one path blocked by GitHub settings outside the repository. A separate read-only GitHub check subsequently observed active branch and tag rules, but could not establish signing-key custody. The source review confirmed **zero** exploitable cryptographic vulnerabilities, which means no such effect was reproduced in this review, not that none exist. The two open questions are passphrase cascade guess cost and the original Debian package handoff on a real polkit installation; the latter received a preventive code change after the reviewed commit. The previous language-change security-state regression is corrected in the reviewed source. CI is configured to test encryption/decryption scenarios on Windows, macOS and Linux, run Linux race checks, dependency review and vulnerability scanning. CI results for any given commit must be checked separately.

Before treating a stable release as independently assured, commission an external cryptographic and implementation audit, validate the Debian privileged path on supported Linux systems, verify real GitHub branch/tag protection and signing-key custody, and perform bounded large-vault recovery tests. Keep originals until a full restore from a backup has succeeded.
