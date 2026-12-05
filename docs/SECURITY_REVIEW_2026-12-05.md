# Security review — 5 December 2026

[Français](SECURITY_REVIEW_2026-12-05.fr.md) · [Security white paper](SECURITY_WHITEPAPER.md)

**Reviewed source:** `a891fc5411dbbbe05948e0c59b4dfc37ae58a795`, before the hardening changes that accompany this report. **Scope:** application, cryptography and keys, archive and recovery formats, GUI secret handling, updater, build and release workflows. **Method:** source inspection only. The audit host could not establish all of the required isolated test controls together, so no target build, test, binary or live GitHub setting was used as audit evidence. A subsequent development test run is described separately below. This review is not an independent external audit or proof of perfect security.

## Result

The review mapped **32 security paths**: 29 covered by source inspection, two independently reviewed hypotheses requiring isolated validation, one blocked by GitHub configuration outside the repository, and none deferred. A separate final coverage critic found no additional path. **Zero exploitable cryptographic vulnerabilities were confirmed.** This means no effect was reproduced in this source-only review; it does not mean the implementation is free of defects.

The source shows several useful controls: age's native hybrid ML-KEM-768/X25519 recipients in public-key mode; explicit scrypt limits in passphrase mode; authenticated finalization of age, OpenPGP and Ascon layers; bounds on split and recovery metadata; TAR path and file-type containment; exclusive publication after successful decryption and any required signature check; and signed update manifests with package size and digest checks. The earlier language-change regression that dropped security options is fixed in the reviewed source and has a dedicated regression test.

## Questions that remain open

| Lead | Source path | Decisive missing evidence |
| --- | --- | --- |
| Cost of guessing a weak phrase in a passphrase-only cascade | `internal/vault/keys.go:115-127`, `internal/vault/vault.go:194,203`, `internal/parano/openpgp.go:123`, `internal/ultra/envelope.go:252` | The same phrase protects every layer, and an outer layer is checked first. Source parameters alone do not prove that an outer guess is cheaper than age/scrypt on attacker hardware. A small isolated dummy-vault comparison is needed. |
| Debian package path after verification | `internal/update/update.go:487-501`, `internal/update/install.go:20-43` in the reviewed commit | The old helper closed its verified file before passing a user-owned path to privileged `dpkg`. An isolated substitution fixture and representative polkit observation are needed to establish an exploit. The accompanying patch removes that path handoff preventively. |

These are **unconfirmed hypotheses**, not assigned severities. The source-only audit could not establish the live GitHub settings. A separate read-only GitHub check on 5 December found active rulesets for `main`, `v*` and `main-*` tags; `main` requires a pull request, native CI checks and CodeQL, while tag update and deletion are prohibited. Default workflow-token permission is read-only and SHA pinning is required. The `UPDATE_SIGNING_SEED` secret exists, but its value, custody and rotation practices were not observable. Tag creation is restricted by a separate rule with an authorized owner bypass.

## Hardening applied after the reviewed commit

- Secret fields now clear on success, failure and cancellation; an abandoned Parano phrase is discarded. Mutable keyfile and signing-seed buffers are cleared where possible. Linux requests zero core dumps and non-dumpable process status; macOS requests zero core dumps. Go/Fyne string copies, clipboard history, swap and privileged memory access remain outside any guaranteed wipe.
- Recovery data is opened relative to the already pinned split-vault directory. A deterministic test swaps the directory name and checks that repair still uses the original parts and sidecar.
- The Debian privileged process receives bounded package bytes on standard input, makes a root-private copy, checks that copy against the signed size and SHA-256, then calls `dpkg`. A Linux unit test uses a dummy installer and verifies rejection of changed bytes; a real polkit integration test is still needed.
- The recipient import dialog now directs users to compare the displayed fingerprint through another trusted channel. The [white paper](SECURITY_WHITEPAPER.md) states the cryptographic and memory limits in both languages.

**Development verification:** the complete Go test suite and `go vet ./...` passed on macOS after these changes; the Linux and Windows updater test packages cross-compiled. The privileged Debian path has not been exercised with real polkit or `dpkg`. Native CI is expected to test the branch on Windows, macOS and Linux, including the Linux dummy-installer test and race detector. Check its actual result before relying on a packaged build.

The historical report of a 400 GiB decryption failure lacks its exact error. Source inspection found streaming restoration and atomic publication, but could not establish the failure's cause. A restore still needs roughly the plaintext output size as free space on the destination volume.
