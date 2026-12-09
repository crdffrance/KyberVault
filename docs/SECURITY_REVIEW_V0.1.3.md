# KyberVault security review for v0.1.3

[Français](SECURITY_REVIEW_V0.1.3.fr.md) · [Security white paper](SECURITY_WHITEPAPER.md)

The review started at commit `e2a13523f68842013372195bf0d414eed83ef7f4` (v0.1.2). It covered desktop inputs and credentials, vault cryptography, TAR and recovery readers, filesystem publication, signed updates, and GitHub workflows. Reviewers followed the source paths from untrusted input to the relevant controls. Development tests use dummy vaults and keys.

| Area | Changes in v0.1.3 |
| --- | --- |
| Updates | The portable installer verifies the SHA-256 and size of the copy it uses and preserves the previous installation if rollback fails. Alpha and Beta query the stable endpoint separately. A signed update manifest is required for numbered releases. |
| Temporary files | macOS removes inherited extended ACLs from staging directories. Windows uses a protected ACL for updater and vault staging. The app rejects volumes where it cannot create a private directory. |
| Restoration and signatures | TAR paths are limited to 4,096 bytes and 256 components before ancestor checks. Inspection and cryptographic processing use one opened stream. Restoration closes decompression and directory resources on failure. Creation checks the expanded archive size policy before publishing compressed vaults. |
| Memory | TAR copy buffers are cleared after each file, including error paths. Protected buffers use dedicated pages. Signing backup formatting keeps the encoded seed in a mutable buffer. Restore fields are masked again when reset. |

The cryptographic review traced age’s hybrid ML-KEM-768/X25519 recipients and passphrase scrypt, OpenPGP AES-256-GCM and Argon2id, Ascon-128a frame authentication, keyfile derivation, and ML-DSA-65 signatures. It also checked that restore completes authentication before publication. Source inspection found no authentication bypass in the cryptographic paths reviewed. The existing vault formats are supported subject to the path limits above.

The cost of guessing weak passphrases reused across cascade layers remains unmeasured. The operating system can refuse to lock memory and dependencies may retain copies. Real polkit behavior, network and removable filesystems, concurrent writes by another user in the selected destination, and signing-key custody require environment-specific validation. The original error is still needed to diagnose the reported 400 GB restore failure. The evidence comes from source review and automated development checks. Independent external cryptographic assurance remains open.
