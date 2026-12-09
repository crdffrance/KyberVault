# Encryption and memory review — 9 December 2026

[Français](SECURITY_REVIEW_2026-12-09.fr.md) · [Security white paper](SECURITY_WHITEPAPER.md)

**Scope:** source paths for age recipients and scrypt, OpenPGP Parano, Ascon Ultra Parano, keyfiles, archive restoration, and process memory guards. This is a maintainer source review with automated tests, not an independent cryptographic audit or proof that the software is free of vulnerabilities.

## Findings and changes

- The age layer uses hybrid ML-KEM-768/X25519 recipients in public-key mode and scrypt in passphrase mode. The envelope profile is checked on decryption. No algorithm break was found in the application code reviewed here.
- Parano fixes its OpenPGP suite and Argon2id cost before derivation, and checks its authenticated final tag before publishing restored files. Ultra Parano authenticates each frame and its final empty frame. The cascade still uses one phrase for multiple derivations in passphrase-only mode; its effective offline-guess cost is not established by this review.
- **Memory exposure fixed:** Ultra Parano previously kept already-consumed plaintext in a reusable reader buffer until garbage collection and could leave buffered plaintext after errors. Its reader now erases consumed bytes immediately and wipes the full buffer on success, authentication failure and cancellation. The writer wipes its plaintext buffer after frames and when closed or aborted.
- Ultra Parano requests OS memory locking for its plaintext frame buffers and short-lived Argon2id phrase and key copies on Linux, macOS and Windows. Parano locks its mutable phrase and session-key copies; keyfile handling and private-key backup handling lock their mutable secret buffers too. These buffers are wiped on exit. Lock failure is tolerated, so this is best-effort defense against swap, not a guarantee. Existing Linux and macOS process guards still request zero core dumps; Linux also disables ordinary dumpability.

## Verification and limits

Automated tests cover frame authentication, damaged and truncated envelopes, round trips, buffer cleanup, and vault restoration. CI runs native Windows, macOS and Linux tests, Linux race detection, dependency review and vulnerability scanning. Check the CI result for the release tag before relying on its packages.

Go and Fyne may retain immutable passphrase strings, and cryptographic dependencies may keep internal key copies. This change cannot guarantee full RAM erasure or defend against privileged process memory access. The earlier [security review](SECURITY_REVIEW_2026-12-05.md) and [white paper](SECURITY_WHITEPAPER.md) describe the broader threat model and unresolved passphrase-cascade question.
