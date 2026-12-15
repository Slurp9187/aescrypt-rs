# Official AES Crypt CLI fixtures

Every `.aes` file here was written by the official AES Crypt command-line
tool from [aescrypt.com](https://www.aescrypt.com/), not by this crate. They
are read by [`tests/official_cli_tests.rs`](../../official_cli_tests.rs).
`.gitattributes` keeps them byte-exact on checkout.

## Tool

- **Program:** `aescrypt.exe`, installed at `C:\Program Files\AES Crypt\aescrypt.exe`
- **Version:** `aescrypt -v` prints `aescrypt_cli 4.0.2.0` (Terrapane Corporation)
- **Platform:** Windows 11
- **Made:** 2026-12-15, by [`regenerate.ps1`](regenerate.ps1)

Every file is format v3 and carries the one extension this CLI writes,
`CREATED_BY` = `aescrypt_cli 4.0.2.0`.

**No v2 files.** AES Crypt 4.x writes v3 only and has no option for an older
format. v0–v2 reading is covered by `tests/test_data/aes_test_files/` and the
aescry fixtures in `tests/test_data/aescry/`.

## Plaintext

The plaintext of a file of length *n* is `pattern(n)` from
[`tests/common.rs`](../../common.rs): byte *i* is `(i * 31) XOR (i >> 9)`,
truncated to 8 bits. `regenerate.ps1` writes the same bytes. For example,
`pattern(17)` is `001f3e5d7c9bbad9f81736557493b2d1f0` in hex.

| Length | SHA-256 of the plaintext |
|-------:|--------------------------|
| 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 1 | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| 15 | `ffe8a81549df6d71828993ca9cf39309ff2a44474c37b20e42c9a2d51b700649` |
| 16 | `1759737b438c8c8b0bab41a34252ec38e963d48ba5f0d9c95bba3a7cc0e6a516` |
| 17 | `0ddd27b7f9c448d35ca3371d20198660ed60849c4be53e22325af4363e4db5db` |
| 196,609 | `6c8cf42c7e81ad2f5df6bdb98623d1c5f054a4f4a72fc4a39c0c33667de9402e` |

## Files

[`manifest.tsv`](manifest.tsv) is the source of truth for both the script and
the tests. Two passwords are used:

- ASCII: `official fixture`
- UTF-8: `pässwörd-日本-🔑` (U+00E4, U+00F6, U+65E5, U+672C, U+1F511). The
  CLI encodes it as UTF-8, as the v3 format requires.

Each file was made with this command, where `PLAIN` is `pattern(len)`
written to a temporary file:

```text
aescrypt -q -e -p PASSWORD [-i ITERATIONS] -o FILE PLAIN
```

| File | Plaintext length | Iterations | Password | SHA-256 of the file |
|------|-----------------:|-----------:|----------|---------------------|
| `v3_len0.aes` | 0 | 1000 | ASCII | `114c640dc5c422426531fd4539c247987dd4f0997cf9453f221e007704463dc9` |
| `v3_len1.aes` | 1 | 1000 | ASCII | `a1148f4fa645bb7f6b935829dddeeb96e1bd9b12c3e2e9ceda27f6ac35d5c8f7` |
| `v3_len15.aes` | 15 | 1000 | ASCII | `adae87806f96ce68fb0f87a5c1ad047abaa0e965fc314c2b09a9088c6547e94f` |
| `v3_len16.aes` | 16 | 1000 | ASCII | `e7f2e90f59ddd497ac87232e6ac1c3dd3e080f13a183acffdf51d4a33fe74741` |
| `v3_len17.aes` | 17 | 1000 | ASCII | `572a9763f1e98d239fce370d8eb2ec37c4295a9de4636e8a54562bee74564ff0` |
| `v3_len196609.aes` | 196,609 | 1000 | ASCII | `290c9a4d6b44204aa198e972fa3b5cc71e6047c321957b3cbb98f2157bcdeba3` |
| `v3_utf8_len0.aes` | 0 | 1000 | UTF-8 | `0fffc3561a703884e2b81d4791208a7b96651bbb56f465b4796d5cd4959b2a57` |
| `v3_utf8_len17.aes` | 17 | 1000 | UTF-8 | `9f1d5d5ba05882ec2a60eccb559738b14fed00d4c5cc2d6bfdd3202ba5d88d1d` |
| `v3_default_iterations_len16.aes` | 16 | 300,000 (CLI default, no `-i`) | ASCII | `c4b3827c271b99d0b6d178d3e59595a06f787fe643c07a4bd096e1f55b45f6fc` |

Most files use 1000 iterations so the debug-build tests stay quick; one uses
the CLI's default to cover the header value it writes on its own.

The largest file is three 64 KiB read spans plus one byte (`SPAN` in
`src/constants.rs`): it crosses span boundaries and ends inside a span. A
larger frozen file reaches no other code and would only grow the published
crate, since ciphertext does not compress. The opt-in tests cover a
multi-MiB file, made fresh on each run.

## Regenerating

```powershell
pwsh tests/fixtures/official/regenerate.ps1
```

The script makes only the files in `manifest.tsv` that do not exist yet.
Each run of the CLI picks fresh random IVs and a session key, so a remade
file never matches the committed one: the committed files stay frozen, and
to remake one on purpose you delete it first. To add a fixture, add a row to
`manifest.tsv`, run the script, and add the row to the table above with the
CLI version the script prints.

The official CLI is licensed and is not run in CI. CI runs the read tests
against these files. The opt-in write tests run on a machine that has the
CLI:

```powershell
$env:AESCRYPT_BIN = 'C:\Program Files\AES Crypt\aescrypt.exe'
cargo test --test official_cli_tests -- --ignored
```
