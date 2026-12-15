# aescry fixtures

These files are copied unchanged from the
[aescry](https://github.com/danielpclark/aescry) crate by Daniel P. Clark,
`tests/data/aescrypt/` at commit
[`c81ed23`](https://github.com/danielpclark/aescry/tree/c81ed239f744519a0ff56651c18abd1b25ea8330/tests/data/aescrypt)
(aescry 1.0.0). aescry is licensed under MIT OR Apache-2.0, the same as this
crate; its MIT licence text is in [`LICENSE-MIT`](LICENSE-MIT). They are
used by [`tests/aescry_tests.rs`](../../aescry_tests.rs).

| File | Contents |
|------|----------|
| `fox.v0.aes` … `fox.v3.aes` | `fox.txt`, encrypted with the password `aescry test ✓` |
| `empty.v0.aes` … `empty.v3.aes` | an empty plaintext, same password |
| `kat.txt` | 12 known-answer streams, three per version 0–3, password `kat password ✓`, fixed IVs and session key |
| `legacy_writer.py`, `kat_writer.py` | the independent Python writers that produced them |

The `✓` tests password encoding: UTF-16LE for versions 0–2, UTF-8 for
version 3.

According to aescry, the v0–v2 files and `kat.txt` were written by the
Python scripts here, which share no code with aescry or with this crate, and
the `*.v3.aes` files by aescry 0.5.0 with 1000 PBKDF2 iterations. Every file
and stream was decrypted with the official AES Crypt 4.7 command-line tool
before it was added.

`.gitattributes` keeps every file here byte-exact on checkout.
