# Archive option formats

[English](ARCHIVE_FORMAT.md) · [Français](ARCHIVE_FORMAT.fr.md)

This document describes the optional framing introduced after `v0.1.1-alpha.3`. All lengths are byte counts. Existing vaults without these options retain their previous age, OpenPGP, and Ascon layers.

## Processing order

1. If a generated keyfile is selected, derive an effective passphrase and write the eight-byte keyfile marker before the encrypted envelope.
2. The plaintext is a TAR stream, optionally wrapped in zlib/DEFLATE. Optional authenticated zero padding follows the TAR or zlib stream.
3. Encrypt with age. Parano adds OpenPGP outside age; Ultra Parano adds Ascon outside OpenPGP.
4. If parts are selected, split the complete encrypted byte stream into numbered files. Optional Reed–Solomon recovery data is calculated over that encrypted stream.

Restoration reverses this order. TAR extraction is staged privately and published only after all layers, recovery checks, and any required detached signature pass.

## Keyfile marker and derivation

A keyfile-protected vault begins with the bytes `89 4b 56 4b 46 30 30 31` (`0x89` followed by `KVKF001`). The marker is outside encryption so the interface can request the second factor. It contains no secret.

A generated `.kvkey` file is exactly 40 bytes: ASCII `KVKEY001` followed by 32 cryptographically random bytes. The effective passphrase is unpadded standard Base64 of:

```
HMAC-SHA256(keyfile_secret, "KyberVault keyfile+passphrase v1\0" || UTF8(passphrase))
```

The effective passphrase replaces the user phrase for age scrypt and, where selected, the Parano and Ultra Parano layers. Their independent random salts remain in their normal envelopes. Keyfiles apply only to passphrase-only protection; they are not a post-quantum public-key mechanism. The marker may be removed or changed by an attacker, causing a denial of service; the encrypted layers still reject an incorrect effective passphrase. A detached signature covers the marker as well.

## Compressed payload

Inside age plaintext, a compressed payload begins with `89 4b 56 5a 4c 49 42 01` (`0x89KVZLIB\x01`). It is followed by one zlib stream (RFC 1950, DEFLATE data per RFC 1951) containing the complete TAR archive. Optional zero padding follows the zlib stream. Uncompressed vaults begin directly with TAR.

The decompressed TAR and any trailing decompressed bytes are checked. Nonzero trailing data is rejected. To limit decompression bombs, the decoded stream must not exceed the smaller of 16 TiB and the larger of 1 GiB or `1024 × encrypted_size + 64 MiB`. The age and outer-layer authentication checks still complete before publication.

## Split vault directory

A `.kvparts` directory contains `manifest.json` and numbered part files `000001.part`, `000002.part`, and so on. The manifest has this shape:

```json
{"format":"kybervault-parts-v1","part_size":1073741824,"size":1234567890,"parts":[{"size":1073741824,"sha256":"64 lowercase hex characters"}]}
```

The example omits later records for brevity. Concatenating the parts in order produces exactly the original encrypted vault bytes. The manifest records each part's SHA-256 digest and size. Part sizes are between 1 MiB and 4 GiB; all but the last part have the declared `part_size`; at most 10,000 parts are allowed. The manifest is limited to 2 MiB. It is transport metadata and is not itself authenticated; the complete encrypted stream and any detached `.sig` remain the cryptographic authority. Do not edit the manifest or rename individual parts.

## Reed–Solomon recovery data

When enabled, `recovery.bin` resides inside the `.kvparts` directory. Its 16-byte header is ASCII `KVFEC001` followed by the total encrypted stream size as an unsigned, big-endian 64-bit integer.

The encrypted stream is divided into 2 MiB stripes. Each stripe has 32 data shards of 65,536 bytes; the final stripe is zero padded for coding only. Two 65,536-byte parity shards are generated with `reedsolomon.New(32, 2)` from `github.com/klauspost/reedsolomon` v1.13.3. Each stripe record contains the first 16 bytes of SHA-256 for all 34 full-sized shards, in data-then-parity order, followed by the two parity shards. Records are therefore 131,616 bytes each.

On read, shards whose digests differ are treated as erasures. At most two erasures per stripe can be reconstructed, and all 34 digest checks must then pass. The original, unpadded ciphertext length is used as output. This mechanism repairs changed bytes when part lengths are intact; it does not reconstruct missing large parts. The recovery file and its digests are not secret or authenticated. The restored encrypted bytes must still pass every encryption tag and any detached signature before plaintext is published.

For a split vault, `vault.kvparts.sig` is a sibling of `vault.kvparts`. The signature signs SHA-512 of the concatenated encrypted bytes, including any leading keyfile marker, under the existing KyberVault ML-DSA-65 signature format. It does not sign the transport manifest or recovery file. Those files can affect availability, but they cannot change accepted plaintext without also producing valid encrypted bytes.
