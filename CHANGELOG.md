# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),  
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - Unreleased

Breaking: errors are typed. Every failure has its own `AescryptError` variant,
so callers match on the variant instead of comparing message text.

### Added

- `verify(input, password) -> Result<DecryptOutcome, AescryptError>`: checks
  the session block, the payload HMAC and the v3 padding without writing any
  plaintext, and reports the version and plaintext length. One pass over a
  plain `Read`, so it needs no `Seek`. It fails with the same errors as
  `decrypt`, in the same order.
- `decrypt_verified` checks in debug builds that the length its first pass
  computes equals what its second pass writes.

### Changed (breaking)

- `AescryptError` is `#[non_exhaustive]`; a `match` on it needs a wildcard arm.
  Adding a variant is no longer a breaking change.
- `AescryptError::Header(String)` and `AescryptError::Crypto(String)` are
  removed. Each case they covered has its own variant:

  | Old (variant and message) | New |
  | --- | --- |
  | `Header("invalid magic header (expected 'AES')")`, `Header("Not an AES Crypt file: invalid magic")` | `NotAescrypt` |
  | `Header("Unsupported version: N")` (from `read_version`) | `UnsupportedVersion(N)`, as `decrypt` already returned |
  | `Header("invalid header: reserved byte must be 0x00 for v1–v3")`, `Header("Invalid header: reserved byte != 0x00")`, `Header("Invalid v0 header: version byte not zero")`, `Header("too many extensions (limit: 256)")` | `MalformedHeader(&'static str)` |
  | `Header("KDF iterations cannot be zero")`, `Header("KDF iterations unreasonably high (>5M)")`, `Header("invalid KDF iterations")` | `IterationsOutOfRange { found }` |
  | `Header("empty password")` | `EmptyPassword` |
  | `Header("session data corrupted or tampered (HMAC mismatch)")` | `SessionAuthFailed` |
  | `Header("HMAC verification failed")` | `PayloadAuthFailed` |
  | `Header("v0: expected 32-byte HMAC trailer")` and the v1/v2 and v3 trailer messages, `Header("v3: missing final plaintext block")` | `MalformedTrailer(&'static str)` |
  | `Header("v3: invalid PKCS#7 padding")` | `InvalidPadding` |
  | `Header("input changed between verification and decryption")` | `InputChanged` |
  | `Crypto("PBKDF2 failed: …")` | `KdfFailed` |
  | `Crypto("password is not valid UTF-8")` | removed: passwords are `&str`, so it could not happen |

  The `&'static str` in `MalformedHeader` and `MalformedTrailer` is message
  detail only, not a stable code.
- `Display` output changes: the `Header error: ` and `Crypto error: ` prefixes
  are gone. Most variants print the old inner message unchanged; the merged
  ones print one message each (for example `not an AES Crypt file (invalid
  magic header)`, and `KDF iterations N outside the accepted range
  1..=5000000`).
- `impl From<&'static str> for AescryptError` is removed. It built a `Crypto`
  error from any string; nothing in the crate used it.
- `utilities::utf8_to_utf16le` is no longer public. It returned the password's
  UTF-16-LE copy as a plain `Vec<u8>`, which this crate could not wipe once a
  caller held it. `derive_ackdf_key` does the conversion internally and wipes
  its copy. Internally it now takes `&str` and cannot fail.

### Documentation

- `DEFAULT_PBKDF2_ITERATIONS` (600,000) no longer claims to be the official AES
  Crypt default. The official source recommends 300,000; 600,000 is this crate's
  own choice. Entries for 0.2.0-rc.12 and later said otherwise and were wrong.
  The value is unchanged.
- `PBKDF2_MIN_ITER` and `PBKDF2_MAX_ITER` now say they match the official
  source's `PBKDF2_Min_Iterations` and `PBKDF2_Max_Iterations`.
- The read path's iteration check uses `PBKDF2_MAX_ITER` instead of repeating
  `5_000_000`. No behavior change.
- `derive_pbkdf2_key` no longer implies that the file-level API clamps the
  iteration count. Only that low-level function clamps `0` to `1`; `encrypt`,
  `derive_setup_key` and the decrypt path reject a count outside
  `PBKDF2_MIN_ITER..=PBKDF2_MAX_ITER`, `0` included, with
  `IterationsOutOfRange`. No behavior change.
- The decrypt path no longer has an `unreachable!` for a version above 3 or
  an `expect` on the HMAC tag length. Neither was reachable from input; the
  "never panics" docs now hold without an exception.

### Fixed

- `read_version` read the two bytes after `"AES"` with a single `read`, so:
  - a reader that hands out data in pieces (a pipe, a socket) could make a
    valid v1–v3 header fail with `MalformedHeader`;
  - an I/O error there was reported as `Ok(0)` (a v0 file) and is now
    `AescryptError::Io`;
  - a reader that reported more bytes than it was given room for hit an
    `unreachable!` and panicked, and now gets `AescryptError::Io` with
    `ErrorKind::InvalidData`.
  `Interrupted` reads are retried. `decrypt` and the CLI do not use
  `read_version` and were not affected.
- `read_version` on exactly four bytes: `"AES"` and a version byte above 3 is
  now `UnsupportedVersion`, as it already was with a fifth byte and from
  `verify`, instead of `MalformedHeader("invalid v0 header…")`. `"AES"` and a
  v1–v3 version byte with nothing after it is a truncated header,
  `Io(UnexpectedEof)`, instead of a bad v0 header. `"AES\x00"` is still a
  4-byte v0 header.
- `decrypt`, `decrypt_verified`, `verify` and `encrypt` retry a read that fails
  with `ErrorKind::Interrupted` in the payload, as the standard library's own
  readers do. Before, a signal that interrupted a read from a pipe or stdin
  failed the call with `Io(Interrupted)`, `decrypt` after writing the
  plaintext up to that point. The header was already retried. This
  predates 0.3.0; `verify` inherited it.
- The header extension limit was off by one: a file with exactly 256
  extensions failed with `MalformedHeader("too many extensions (limit:
  256)")`. 256 are now accepted and the 257th is rejected, as the message and
  docs said.

### Tests

- Interoperability fixtures from the independent
  [aescry](https://github.com/danielpclark/aescry) crate in
  `tests/test_data/aescry/` (MIT OR Apache-2.0, attributed there): v0–v3
  files with a non-ASCII password and header extensions, all checked
  against the official AES Crypt 4.7 tool, and 12 known-answer streams.
  `tests/aescry_tests.rs` decrypts and verifies all of them and reproduces
  the v3 streams byte for byte.
- Fixtures written by the official AES Crypt CLI (`aescrypt_cli 4.0.2.0`) in
  `tests/fixtures/official/`: v3 files of 0, 1, 15, 16, 17 and 196,609
  bytes, an ASCII and a UTF-8 password, and one at the CLI's default 300,000
  iterations, with the command, password and plaintext of each in the README
  there. `tests/official_cli_tests.rs` decrypts all of them byte for byte,
  checks their headers, and checks that a wrong password or a flipped byte
  in any authenticated region fails without output. `regenerate.ps1` makes
  any missing fixture and leaves existing ones alone.
- Opt-in tests against the official CLI itself, ignored by default because
  it is licensed and not installed in CI: with `AESCRYPT_BIN` set,
  `cargo test --test official_cli_tests -- --ignored` has the official CLI
  decrypt this crate's files (including ones with `CREATED_BY` and other
  header extensions, built in the test; `encrypt` still writes none), and
  has this crate decrypt fresh files from the official CLI, up to 2 MiB.
- `tests/fixtures/official/manifest.tsv` records each fixture's SHA-256 and
  the tests check it, so a fixture regenerated by this crate, or replaced by
  any other valid file, fails instead of turning the interop tests into a
  self-round-trip. `official_fixtures_verify` checks the version and
  plaintext length `verify` reports.
- `bad_hmac_wins_over_bad_padding` now says which of its checks is the
  precondition (the ciphertext's padding really is bad) and which is the
  property (with a failing tag, one bit or all of it, every entry point
  reports `PayloadAuthFailed`, never `InvalidPadding`).
- `tests/interrupted_reader_tests.rs`: `Interrupted` in the header, the
  payload and the trailer, through every entry point.
- CI tests the packaged crate: it builds the crates.io tarball, unpacks it
  outside the workspace, and runs the suite there, so the `include` list
  cannot drop a file the tests need. The semver check covers `aescrypt-cli`
  too.

## [0.2.1] - 2026-11-30

No API or output change since 0.2.0.

### Changed

- `secure-gate` moves to its 0.10 line, `"0.10"` (was `"0.9"`). 0.9.x gets no
  more fixes upstream once 0.10.0 ships, so staying on it would cut consumers
  off from secure-gate's security patches. None of 0.10's breaking changes
  reaches this crate: it does not enable `sealed`, and every `Dynamic` it builds
  names its type. No source change was needed. No secure-gate type appears in
  this crate's public API (#48), so this is not a breaking change for consumers.

## [0.2.0] - 2026-11-14

First stable release of the 0.2 line. From this release the public API follows
semantic versioning: breaking changes wait for 0.3.0. The API is the same as
0.2.0-rc.20.

### Changed

- `secure-gate` now uses a caret requirement on its stable line, `"0.9"`,
  instead of the exact `=0.9.0-rc.19` pin, so consumers take its patch releases
  without waiting for this crate. 0.9.0 has the same API as rc.19, and its only
  source changes are doc comments in the `sealed` module, which this crate does
  not enable. No secure-gate type appears in this crate's public API, so a
  consumer's graph may hold any 0.9.x.
- The README dependency snippet is now `aescrypt-rs = "0.2"`.

## [0.2.0-rc.20] - 2026-11-13

### Changed

- `secure-gate` is re-pinned from `=0.9.0-rc.18` to `=0.9.0-rc.19`. Nothing
  rc.19 changes reaches this crate's API or output: rc.19 adds
  `sealed_dynamic_newtype!` and a conversion impl for `dynamic_newtype!`, both
  under the `sealed` feature, which this crate does not enable, and otherwise
  changes documentation and CI. The release exists so a consumer's graph can
  hold one `secure-gate`, which this crate's exact pin otherwise prevents.

## [0.2.0-rc.19] - 2026-11-12

### Changed

- `secure-gate` is re-pinned from `=0.9.0-rc.17` to `=0.9.0-rc.18`, the last
  candidate before 0.9.0. Nothing rc.18 changes reaches this crate's API or
  output. rc.18 makes the bech32 checksum types private, renames
  `traits::revealed_secrets` to `traits::encoded_secret`, stops enabling serde's
  `derive` and raises its serde floor to 1.0.95; this crate names none of those
  and enables none of secure-gate's serde or encoding features. rc.18's wipe fix
  for rejected hex, Base32 and Base64url input is in decoders this crate does not
  call. The release exists so a consumer's graph can hold one `secure-gate`,
  which this crate's exact pin otherwise prevents.

## [0.2.0-rc.18] - 2026-10-29

### Changed

- **MSRV raised from 1.85 to 1.87.** `secure-gate` 0.9.0-rc.16 declares
  rust-version 1.87. It raised its MSRV for RUSTSEC-2026-0385, which affects
  ctutils before 0.4.4. `rust-toolchain.toml` and CI now pin 1.87.
- `secure-gate` is re-pinned from `=0.9.0-rc.15` to `=0.9.0-rc.17`, the 0.9.0
  candidate. rc.16 removed `from_rng` and the `From*Str` decoder traits, and this
  crate used neither. rc.16 also requires `zeroize` 1.9.1 or later. rc.17 moves
  secure-gate's optional bech32 support to `bech32` 0.12 and wipes Poly1305 state
  under its `sealed` feature. This crate enables neither, so neither change
  reaches its build.
- **The RustCrypto dependencies move to their current generation:** `aes` 0.9
  (was 0.8), `hmac` 0.13 (was 0.12), `sha2` 0.11 (was 0.10) and `pbkdf2` 0.13
  (was 0.12), which bring `cipher` 0.5 and `digest` 0.11. `hmac` now pulls in
  ctutils for its tag comparison; the lockfile holds 0.4.7, which is past the
  advisory. On Rust 1.87 the resolver picks `aes` 0.9.2 and `sha2` 0.11.0;
  `aes` 0.9.3 and `sha2` 0.11.1 need Rust 1.89 and 1.88 and are taken on newer
  toolchains.
  - **`hmac` and `sha2` are now built with their `zeroize` features**, which
    they did not have before. The HMAC inner and outer states (derived from the
    setup, session and payload keys), the SHA-256 state of the v0–v2 ACKDF, and
    their block buffers are now wiped when they drop. Until now the crate-level
    Security Model listed them as residue this crate could not reach. `aes`
    keeps its `zeroize` feature, so its key schedule is wiped as before.
  - **The file format is byte-identical.** `tests/span_golden_tests.rs` and
    the fixed test vectors pass unchanged.
  - **Faster.** On `benches/throughput.rs` (64 MiB, two alternating rounds
    against 0.2.0-rc.17's code), measured on Rust 1.87 with `aes` 0.9.2 and
    `sha2` 0.11.0 on one high-end x86 desktop with AES-NI:
    - encrypt: 480 → 719 MiB/s
    - decrypt: 955 MiB/s → 1.94 GiB/s
    - `decrypt_verified`: 512 MiB/s → 1.05 GiB/s

    `benches/small_files.rs` is 15–55% faster per call.
  - **Breaking, advanced API only.** `encryption::encrypt_session_block` takes
    `&aes::Aes256Enc` and `&mut HmacSha256`, and `encryption::write_hmac` takes
    `HmacSha256`; these now name the `aes` 0.9 and `hmac` 0.13 types. A caller
    of those functions must use the same versions. `encrypt`, `decrypt`,
    `decrypt_verified` and the other crate-root functions name no RustCrypto
    type and are unaffected.
- `criterion` (dev-dependency) moves from 0.7 to 0.8, which the 1.87 floor now
  allows.

## [0.2.0-rc.17] - 2026-10-28

### Added

- `benches/small_files.rs`: the fixed cost per call of `encrypt`, `decrypt` and
  `decrypt_verified` on small payloads, with a 1-iteration KDF so the stream
  loop's own cost shows. The sizes cover the edges of the growing spans (1, 4
  and 16 KiB) and one byte past each. The other benches missed the small-file
  regression fixed in 0.2.0-rc.16 (#73). It uses only the public API, so it also
  runs against older releases; its header gives the recipe for comparing
  against 0.2.0-rc.15.

## [0.2.0-rc.16] - 2026-10-26

### Added

- `VERSION`: this crate's version as published (`env!("CARGO_PKG_VERSION")`), so a
  dependent can report the release it actually linked. `aescrypt-cli --version` uses it.
- `constants::SPAN` (64 KiB): the most bytes the streaming loops read, process and
  write per call. Informational; it may change in any release, and the file format
  does not depend on it.

### Changed

- **Encryption and decryption stream in 64 KiB spans** (#68). They used to read,
  MAC and write 16 bytes at a time: 4.2 million reads and writes per pass over a
  64 MiB file. Now each call reads up to 64 KiB, updates the HMAC once, and writes
  once. Decryption runs all of a span's CBC blocks through AES-NI's 8-block
  pipeline. Encryption, which CBC makes serial, runs each 256-byte piece inside one
  call into the AES backend instead of one call per block; that saves a feature
  check and call per block on x86 with AES-NI. Both passes of `decrypt_verified`
  share the same framing.
  - **The file format is byte-identical.** `tests/span_golden_tests.rs` checks what
    the crate writes against an independent reference at sizes around the block
    and the span, and pins a digest of its v3 files generated before the change.
    The crate only reads v0–v2; their files come from an independent builder in
    the tests, and must decrypt exactly through both entry points, including
    through readers that return 1 to 4097 bytes at a time.
  - **`decrypt_verified` still writes nothing before the tag check** and, for v3,
    the padding check. New tests tamper with and truncate multi-span files for
    v0–v3 and require 0 bytes written. Each guard was removed once and seen to
    fail.
  - **Writes per call.** Decrypting 1 MiB makes at most 19 writes, where it made
    about 65 000. That is where most of the gain is for a writer that pays per call,
    such as a file or a pipe, and it holds on any machine.
  - **Throughput**, relative to 0.2.0-rc.15 on the crate's 64 MiB benchmark (from
    memory to `io::sink()`, one KDF iteration): encryption about 1.5× as fast,
    decryption about 3.5×, `decrypt_verified` about 3×. Both versions were measured
    back to back on one high-end desktop (Ryzen 9 9950X3D, with AES-NI and SHA-NI).
    Absolute speed depends on the CPU and will be lower on most machines; the
    ratios were not measured anywhere else.
  - **Memory follows the payload, up to a constant.** Each call starts with a
    1 KiB span and grows it 4× (to 4, 16, then 64 KiB) only while its fills come back
    full. A small file therefore holds a few KiB, where it used to hold a 64-byte
    ring. A large file holds one 64 KiB span when encrypting, and briefly 80 KiB
    while the last growth step copies the 16 KiB span into it before that one is
    wiped and freed. It holds two (about 128 KiB, the same at 1 MiB and 64 MiB) when
    decrypting, and the growth steps stay below that; the MAC-only first pass of
    `decrypt_verified` holds one. Each span is a `secure_gate::Dynamic<[u8]>`, a
    boxed slice that cannot grow, allocated zeroed on the heap and wiped on drop; a
    span that grows is copied into the larger one and wiped.
  - **Small files are not slower.** A first version of this change used fixed
    64 KiB spans. That made files under about 10 KiB 2–5× slower per call than
    0.2.0-rc.15 (with a 1-iteration KDF), because every call allocated, zeroed and
    wiped them. With growing spans, encrypt and decrypt are as fast as 0.2.0-rc.15
    or faster at every size from 1 KiB, on the same desktop. An empty file costs
    about 0.3 µs more. A streaming caller sees a few smaller reads (1, 3, 12 and
    48 KiB) at the start of a large file, then reads of up to 64 KiB (65 504 bytes when
    decrypting, since 32 bytes carry over between spans). Writes are unchanged,
    because a span reaches its full size before any of it is processed.
  - **Output arrives a span at a time.** On a slow stream (a pipe, a socket),
    nothing is written until 64 KiB has arrived or the input ends, where it used
    to follow the input 16 bytes at a time.
  - **`decrypt()` still writes plaintext before the tag is checked**, as
    documented, now in pieces of up to 64 KiB.
  - **A `File` no longer needs a `BufReader`** for speed. The docs that advised one
    for `decrypt_verified` now say so.
- `aescrypt-cli`'s exact pin on this crate moves to `=0.2.0-rc.16`.
- The rustdoc's MSRV note says edition 2024; it still said 2021.
- **Correction to 0.2.0-rc.10.** That entry says plaintext-equivalent bytes "never
  exist outside a zeroize-on-drop buffer, on any code path". That holds for this
  crate's own code, but not inside `aes`. Its software backend copies each block into
  a stack batch it does not wipe: during encryption, plaintext XOR the previous
  ciphertext block; during decryption, the block before its CBC XOR. `aes` 0.8 uses
  that backend on x86 without AES-NI and on aarch64 unless built with
  `--cfg aes_armv8`. This is upstream residue of the kind the crate-level Security
  Model already lists for the hashers; nothing here can wipe it.

### Removed

- `aliases::RingBuffer64`, the 64-byte ring of the old decryption loop. Nothing
  uses it any more.

## [0.2.0-rc.15] - 2026-10-20

### Changed

- `secure-gate` is re-pinned from `=0.9.0-rc.13` to `=0.9.0-rc.15`, keeping the
  encrypted-file-vault dependency graph on a single copy of `secure-gate`. No API
  change in this crate: its public signatures, aliases and behavior are unchanged.
  Every change in secure-gate rc.14 and rc.15, including rc.15's removal of
  `LockError::page_too_large`, is confined to the opt-in `sealed` feature, which is
  not enabled here.
- `aescrypt-cli`'s exact pin on this crate moves to `=0.2.0-rc.15`, and its own
  `secure-gate` pin to `=0.9.0-rc.15`, matching this crate's.

## [0.2.0-rc.14] - 2026-10-18

### Changed

- `secure-gate` is re-pinned from `=0.9.0-rc.12` to `=0.9.0-rc.13`, so that the
  encrypted-file-vault dependency graph, which depends on this crate, can carry a
  single copy of `secure-gate`. No API change in this crate: its public
  signatures, aliases and behavior are unchanged. secure-gate rc.13's one breaking
  change, rejecting `derive: [ConstantTimeEq]` on the shaped newtype arms, does not
  reach this crate, which declares no newtypes and only imports the trait to call
  `ct_eq`. Its new `sealed` feature is opt-in and not enabled here.
- `aescrypt-cli`'s exact pin on this crate moves to `=0.2.0-rc.14`, and its own
  `secure-gate` pin to `=0.9.0-rc.13`, matching this crate's.

## [0.2.0-rc.13] - 2026-10-15

### Added

- **`decrypt_verified`**, which checks the payload HMAC before any plaintext reaches
  the output (#58). It takes `R: Read + Seek` and reads the payload twice. Pass 1
  derives the key once, streams the ciphertext through the HMAC and compares the
  tag. For v3 it also checks the final block's PKCS#7 padding, decrypting that one
  block into a wiped buffer that is never written. Pass 2 seeks back to where the
  payload starts and decrypts it, with the same session key. The tag, the trailer
  and the final-block length byte must match pass 1's, or it fails with
  `"input changed between verification and decryption"`. A tampered or truncated
  payload, a wrong password, or invalid v3 padding writes **0 bytes**. That
  includes a wrong v0 password, where `decrypt` writes garbage before failing. On
  success the output is identical to `decrypt`'s. It returns a
  `#[non_exhaustive] DecryptOutcome { version, plaintext_len }`, which holds no
  secret; `length_authenticated()` is `false` for v0–v2, whose final-block length
  byte is outside the HMAC. Memory stays bounded: the same 64-byte ring serves both
  passes, and a counting-allocator test (`tests/streaming_memory.rs`) checks that
  heap growth does not depend on file size.
- A `verified_differential` fuzz target that runs `decrypt_verified` and `decrypt`
  side by side.

### Changed

- `decrypt` itself is unchanged in behavior. Internally its header, KDF and
  session-block steps moved into a shared helper, and its ring loop is shared with
  `decrypt_verified`'s MAC-only first pass.
- `aescrypt-cli`'s exact pin on this crate moves to `=0.2.0-rc.13`.

## [0.2.0-rc.12] - 2026-10-12

### Added

- **`aescrypt-cli`**, a command-line tool, as a new crate in a Cargo workspace rooted at
  this package. It has its own changelog (`aescrypt-cli/CHANGELOG.md`) and version line.
  Adding it changed neither this crate's dependencies, its MSRV, nor the list of files it
  packages. A bare `cargo test` at the root still builds the library alone; use
  `--workspace` for both.

### Changed

- `DEFAULT_PBKDF2_ITERATIONS` is now 600,000 (was 300,000), matching the official AES
  Crypt tool (4.7). It is the iteration count for newly encrypted files that use the
  default; every file stores its own count, so files written with either value decrypt
  unchanged. Key derivation for those files takes about twice as long. The API is
  unchanged.
- Documentation is required and enforced. A `[workspace.lints]` table denies missing docs
  (public and private items), missing `# Errors` and `# Panics` sections, and broken,
  private or redundant intra-doc links; a new `rustdoc` CI job builds the docs with
  warnings denied, private items included. Cargo does not apply these to crates that
  depend on this one. Examples on `encrypt`, `decrypt` and in five of the six README
  examples now run as doctests instead of only compiling; the sixth reads placeholder
  bytes, so it only compiles.
- `fuzz/Cargo.toml` declares an empty `[workspace]` table so the new root workspace
  doesn't claim it.

### Fixed

- The v3 padding check builds its comparison block inside a zeroizing wrapper; it used to
  copy up to 15 bytes of the final plaintext block into a plain stack array that was not
  wiped. Results are unchanged, and the check now has unit tests for every branch.
- The `aliases` docs no longer claim every alias zeroizes on drop: `HmacSha256` is the
  `hmac` crate's type and its internal state is not zeroized.

## [0.2.0-rc.11] - 2026-09-15

> **Publishable.** `secure-gate` is an exact registry pin, so what CI builds is what a
> downstream consumer gets. During development this dependency floated on secure-gate's git
> `main` while the two crates coordinated API fixes; that is now resolved and the git source is
> gone from both lockfiles.
>
> The pin is `=` rather than a caret on purpose. secure-gate is still in RC and ships breaking
> changes between them — rc.9 deleted the alias macros this crate was built on, rc.12 reshaped
> `Dynamic::new_with`. A published requirement travels to dependents while a lockfile does not,
> so a caret would let a downstream build float onto an RC this crate never tested.

### Breaking Changes

- **Minimum supported Rust version (MSRV) is now 1.85** (previously 1.70), and
  `rust-toolchain.toml` pins 1.85. This re-lands the raise first announced in [0.2.0-rc.7] and
  silently reverted in [0.2.0-rc.8]; see the note on that section. Forced by the dependency
  set — `secure-gate` 0.9, `rand` 0.10, `getrandom` 0.4, `zeroize` 1.9 and `clap` 4.6 all
  declare exactly 1.85, and nothing in the graph wants 1.86+.

  The 1.70 floor protected no one: every sibling project is already 1.85 or above, the
  third-party CLI fork moved itself to edition 2024 / 1.85+, and the floor was never tested —
  `Cargo.toml`, `src/lib.rs` and `README.md` all claimed CI enforced it while no such job
  existed. Consumers who genuinely need 1.70 should pin `v0.1.6`, which stays on crates.io.

  Per [#49] this ships in the `0.2.0-rc` line rather than forking a `0.3.0`: `0.2.0` has never
  been released, so there are no stable consumers a parallel lane could protect.

- **Rust edition 2024** — `edition = "2024"` in both `Cargo.toml` and `fuzz/Cargo.toml`. Like
  the MSRV raise this re-lands a [0.2.0-rc.7] change that [0.2.0-rc.8] reverted undocumented.
  `cargo fix --edition` produced **zero source changes**, confirming that entry's assessment.

  The edition change that actually mattered here was the new temporary and tail-expression drop
  scope, since this crate's security model is `ZeroizeOnDrop`. The surface was surveyed and is
  empty: no `if let` / `while let` anywhere takes a `with_secret` call as its scrutinee, and the
  two tail-position `with_secret` calls are both benign — `encryption/write.rs` is a whole
  function body with no locals to reorder against, and `decryption/read.rs` is a `?`-terminated
  statement whose tail is `Ok(buf)`. Dropping *earlier* is safe for zeroization regardless; the
  residual risk was borrow/move breakage, which fails at compile time.

  `#![forbid(unsafe_code)]` makes `unsafe_op_in_unsafe_fn` moot, and there are no bare `gen`
  identifiers for the keyword reservation to catch. Macro hygiene is a non-issue by
  construction: a `macro_rules!` matcher is interpreted in the edition of the crate that
  *defines* it, and `secure-gate` is already edition 2024.

  The only diff beyond the two manifest lines is import reordering, from rustfmt's 2024 style
  edition.

- **`secure-gate` moved from `0.8.0-rc.10` to `=0.9.0-rc.12`.** Numbering is not comparable
  across the two lines — the 0.8 and 0.9 branches are tagged in dated pairs, so `0.8.0-rc.10`
  is content-equivalent to **`0.9.0-rc.7`**, making this an rc.7 → rc.12 move, five release
  candidates. Absorbed:
  - `fixed_alias!` / `dynamic_alias!` / the generic variants were **deleted**; see Changed.
  - `len()` / `byte_len()` / `is_empty()` moved from `RevealSecret` to a new `SecretLen` trait.
    No effect here — this crate only calls `.len()` on the revealed slice inside the closure.
  - `Fixed::new` gained a `T: FixedStorage` bound. No effect — `[u8; N]` satisfies it at every
    `N`, including the const-generic `N` in `read_exact_span`.
  - `Fixed::new_with` moved to the generic impl and can now need a type annotation (E0282).
    No effect — this crate never calls it.
  - `RevealSecret::into_inner` returns the plain value, and protection now ends at that call.
    No effect — this crate never calls it.
  - A zero-sized `Fixed` no longer constructs. No call site instantiates `SpanBuffer<0>`.

### Changed

- **Replace the deleted `secure-gate` alias macros with plain `pub type` aliases**
  (`src/aliases.rs`, and a tenth invocation in `benches/kdf.rs`). This is the spelling the
  upstream migration table prescribes, and it is what the macros already expanded to, so the
  nine alias types are unchanged in identity, protection and public API. `SpanBuffer<const N>`
  is untouched: `fixed_newtype!` takes a size *literal* and has no const-generic arm, so a
  generic alias stays structural permanently, by upstream design.

  Nominal `fixed_newtype!` newtypes were evaluated and rejected for now. They would break 51
  type-mismatch sites across 6 files — dominated not by the read path but by KDF argument
  passing, where the mismatches are spec-mandated (in AES Crypt the public IV *is* the PBKDF2
  salt, and the setup key and derived key are one value at two lifecycle points). Two alias
  names would end up with zero conforming call sites in the library. An exhaustive audit found
  no instance anywhere of a wrong-role value reaching a same-size parameter, so the conversion
  would have caught nothing while silently changing the meaning of 11 public signatures.

- **Delete the entire MSRV pin stack — ten `=` pins, not the five [#49] lists.** None was used
  in code; all existed solely to hold 1.70 on a fresh resolve. Removed from `[dependencies]`:
  `quote`, `syn`, `unicode-ident`, `zeroize`, `zeroize_derive`. Removed from
  `[dev-dependencies]`: `rayon`, `rayon-core`, `zmij`, `half`, `winapi-util`. The six
  explanatory comment blocks documenting them are deleted with them.

  `zeroize = "=1.8.2"` is the one with downstream reach: as an exact `[dependencies]` pin it
  made `zeroize 1.9.0` unreachable workspace-wide, which had already blocked a dependency
  refresh in `encrypted-file-vault`. It is removed rather than relaxed — nothing in this crate
  calls `zeroize` directly; it reaches the graph through `aes`'s `zeroize` feature and
  `secure-gate`'s own `^1.8`.

- **`criterion` 0.4 → 0.7** (dev-dependency). All five benchmarks compile unmodified: the
  `criterion_group!` / `criterion_main!` expansions are character-identical between the two
  versions, and every bench already used `std::hint::black_box` rather than the deprecated
  `criterion::black_box`. **Not 0.8**, which declares rustc 1.86. Note 0.7 resolves `clap` 4.6
  (edition 2024, `rust-version = "1.85"`) — satisfied with zero margin, which is why
  `cargo bench --no-run` is now a CI job rather than a suggestion.

- **`utilities::xor_blocks` is `pub const fn` again.** It was demoted to `pub fn` for 1.70,
  which lacked `&mut` in `const fn`; that stabilized in Rust 1.83. Restoring it fulfils the
  promise its own doc comment made, and the paragraph explaining the demotion is removed.

- **Both lockfiles moved from format v3 to v4**, written by cargo 1.85. Cargo has read v4 since
  1.78, comfortably below the new floor.

- **`fuzz/Cargo.toml` now declares `rust-version = "1.85"`.** It declared no MSRV at all, so the
  MSRV-aware resolver configured in `.cargo/config.toml` had nothing to rank against there and
  that lockfile resolved unconstrained.

- **BREAKING — remove `secure-gate` types from the password-taking public API** ([#47]).
  Every public function that accepted a password now takes `&str` instead of
  `&PasswordString` (`secure_gate::Dynamic<String>`):

  | Function | Before | After |
  | --- | --- | --- |
  | `encrypt` | `password: &PasswordString` | `password: &str` |
  | `decrypt` | `password: &PasswordString` | `password: &str` |
  | `derive_ackdf_key` | `password: &PasswordString` | `password: &str` |
  | `derive_pbkdf2_key` | `password: &PasswordString` | `password: &str` |
  | `encryption::derive_setup_key` | `password: &PasswordString` | `password: &str` |
  | `Pbkdf2Builder::derive_secure` / `derive_secure_new` | `password: &PasswordString` | `password: &str` |

  **Why.** `PasswordString` is `secure_gate::dynamic_alias!(pub PasswordString, String)`.
  Naming it in a signature made *this crate's* `secure-gate` version transitively binding
  on every consumer: two `secure-gate` versions in one dependency graph are two distinct
  types with identical names, so the call site fails with
  `error[E0308]: mismatched types: expected \`Dynamic<String>\`, found \`Dynamic<String>\``.
  Sibling crates (`odf-crypto`, `msoffice-crypto`, `age-hpke-pq`) use `secure-gate`
  purely internally and are free of this; `aescrypt-rs` was the odd one out. After this
  change, this crate's `secure-gate` version is an internal implementation detail again.

  **Memory hygiene is unchanged.** `&str` is a borrow: the password is read in place
  (`str::as_bytes`) all the way to `pbkdf2`/`sha2`, and no copy of it is made or stored
  anywhere on the path. Everything *derived* from it stays wrapped — the UTF-16-LE
  expansion in `derive_ackdf_key` is still a `Dynamic<Vec<u8>>`, and salts, IVs, setup
  keys, session keys and HMAC tags remain `secure-gate` aliases internally. What moves is
  *ownership of zeroization*: the password is now the caller's to zeroize. The documented
  pattern is a scoped borrow out of whatever zeroize-on-drop container the caller already
  has:

  ```rust,ignore
  // caller keeps the secret wrapped; the borrow never escapes
  secret.with_secret(|pw| encrypt(input, output, pw, iterations))
  ```

  **Migration.** Replace `PasswordString::new(s)` + `&password` with the string itself, or
  keep your wrapper and pass a scoped borrow as above. `Dynamic<String>`,
  `Zeroizing<String>`, `EncodedSecret` and anything else that derefs to `str` all work.
  A consumer that already holds its password in its own zeroize-on-drop container no
  longer has to materialise a bare `String` just to satisfy this crate's wrapper, so the
  boundary loses a plaintext copy rather than gaining one.

  The crate version is deliberately **not** bumped here: `0.2.0` has not shipped stable
  precisely so a break like this can still land inside the `0.2.0-rc` series.

  [#47]: https://github.com/Slurp9187/aescrypt-rs/issues/47
  [#49]: https://github.com/Slurp9187/aescrypt-rs/issues/49

- `derive_ackdf_key` drops one indirection: `password.with_secret(|pw| utf8_to_utf16le(pw.as_bytes()))`
  became `utf8_to_utf16le(password.as_bytes())`. No copy, no behaviour change. Its
  `AescryptError::Crypto` "not valid UTF-8" variant is now structurally unreachable (a
  `&str` is always valid UTF-8); the `Result` is retained for signature stability and is
  documented as such.
- **Docs corrected where this change falsified them.** `kdf/pbkdf2.rs` no longer claims
  "`password`, `salt`, and `out_key` are all secure-gate aliases and zeroize on drop" — it
  now states that the password is a borrow and the caller's to zeroize, and shows the
  scoped-borrow pattern in the example. Same correction on `encrypt`, `decrypt`,
  `derive_ackdf_key`, `derive_setup_key`, `Pbkdf2Builder`, the crate-level Security Model
  (new "Password ownership" section), and the README (new "Password handling" section).
  Every doc example that built a `PasswordString` to call the API was updated.

### Removed

- **BREAKING** — the root re-export `pub use aliases::PasswordString`. The alias itself is
  unchanged and still available at `aescrypt_rs::aliases::PasswordString`; it is simply no
  longer in the crate root, which now contains no `secure-gate` type at all. Migration:
  `use aescrypt_rs::aliases::PasswordString;`.

### Added

- **An MSRV CI workflow** (`.github/workflows/msrv.yml`), running `cargo +1.85 test
  --all-features`, `cargo +1.85 bench --no-run`, and the same tests on stable. `Cargo.toml`,
  `src/lib.rs` and `README.md` have asserted since rc.8 that CI enforced the MSRV; no such job
  existed, and the only workflow in the repo was `fuzz.yml`, whose path filters mean it never
  ran on a manifest change. The `bench --no-run` step is the sole guard on the criterion 0.7 →
  clap 4.6 zero-margin edge.
- Crate-level **"Dependency coupling"** section (and a README counterpart) recording that
  the lower-level primitives under `encryption::*` / `decryption::*` still exchange
  `aliases::*` types by design — so **naming anything from `aescrypt_rs::aliases::*` (or
  calling a function that does) re-acquires the `secure-gate` version coupling**. Callers
  who stay on `encrypt()` / `decrypt()` / the KDFs never see it. Those primitives stay
  `pub`: they have real consumers (`tests/vector_tests.rs` builds a v3 file stage by stage
  to diff against the official vectors; `fuzz/src/lib.rs` differential-tests the legacy
  builder against the read path), they are documented API since 0.2.0-rc.9, and they cost
  nothing to consumers who do not opt in.
- `tests/encrypt_tests.rs::roundtrip_with_wrapped_secret_borrow` — a round-trip through
  `PasswordString::with_secret`, pinning the documented scoped-borrow pattern so it cannot
  silently stop compiling.

### Fixed

- **The crate-level Security Model overstated the memory-hygiene guarantee.** It said the
  password was "the **one exception**" to everything being wrapped and zeroized. It is not.
  Third-party cipher and hasher internals are a second category this crate cannot reach:
  `HmacSha256` carries opad/ipad state derived from the setup, session and payload keys, and
  `hmac` 0.12 has no `Drop` impl and no zeroize feature to enable, so that state persists until
  its stack frame is reused. `sha2` 0.10 is the same for SHA-256 chaining state — already noted
  locally in `kdf::ackdf` but never surfaced in the Security Model, so the crate documented one
  instance of the class and asserted the class did not exist.

  `aes` is the counter-example that makes the distinction worth drawing: it is built with its
  `zeroize` feature, so the AES key schedule *is* wiped on drop. The difference is a feature
  flag in another crate's manifest and is invisible at the call site.

  Recovering a key from HMAC state is preimage-hard, but the state is sufficient to forge tags
  under the key it was built from. No code change — there is no fix available at `hmac` 0.12 —
  but the claim is now accurate, and the four construction sites carry a note. README updated
  to match.

  Found by testing a rule proposed by another secure-gate consumer: *every `with_secret`
  closure returns either a non-secret or an already-wrapped secret*. The deref-focused audit
  that found the two leaks above could not have surfaced this — `new_from_slice(key)` takes a
  `&[u8]` and returns an owned value, with no deref and no `Copy` involved.

- **Two false claims in the shipped rustdoc.** `Pbkdf2Builder::with_salt` documented that it
  accepts "a literal array or a [`Salt16`]" — the second half never compiled, because `Salt16`
  is `Fixed<[u8; 16]>` and no `impl Into<[u8; 16]>` exists for it (unwrapping one into a bare
  array is what the wrapper exists to prevent). It now states what is actually accepted, plus
  an explicit escape hatch. And `DecryptionContext::decrypt_cbc_loop` primed the ciphertext
  ring with a buffer typed `EncryptedSessionBlock48`, which holds payload ciphertext, not a
  session block; retyped to `SpanBuffer<48>` — the same underlying `Fixed<[u8; 48]>`, so no
  behaviour change. Same-size aliases are interchangeable by design, so a wrong name costs
  nothing at compile time and misleads every later reader.

### Security

- **`extract_session_data` no longer copies the v0 setup key through an unzeroized temporary.**
  The v0 branch wrote its outputs with `Iv16::from(*iv)` / `Aes256Key32::from(*key)`.
  Dereferencing the inner array produces a bare `[u8; 16]` / `[u8; 32]` on the stack that
  `From` then copies into the wrapper — and nothing zeroizes it. For a v0 file the setup key
  *is* the master key, so a copy of it outlived its wrapper, contradicting this module's own
  claim that "no plaintext key bytes survive the call frame".

  Being lexically inside `with_secret` does not protect the value: the guard is `&`-scoped
  access and a deref escapes it, while `[u8; N]: Copy` makes the copy invisible at the call
  site. Now copied wrapper-to-wrapper, the shape the same function already used for the v1+
  CBC path. Behaviour is identical — same bytes, same order, no format change.

  Found by generalising a hazard measured upstream on `From<&[u8]>` / `From<&str>`, where the
  ergonomic conversion copies and `new(owned)` moves: the `From<[u8; N]>` spelling carries the
  same hazard whenever its argument was manufactured by a deref.

- **`encrypt_stream` no longer copies the session IV through an unzeroized temporary.** Same
  shape as above — `Block16::new(*siv)` materialised a bare `[u8; 16]` that nothing wiped — and
  lower stakes, since an IV is not a key. It is still protected material rather than public: the
  session IV is encrypted inside the session block, unlike the file's public IV. Now copied
  wrapper-to-wrapper.

  With this, every remaining deref inside a `with_secret` closure in the crate was audited and
  carries public data only: extension lengths, iteration counts, the public IV (which is in the
  file header in the clear), and CBC ciphertext chaining blocks.

## [0.2.0-rc.10] - 2026-07-06

### Changed

- Bump `secure-gate` pin to `=0.8.0-rc.10`.
- **MSRV (1.70) integrity — pin `zeroize` / `zeroize_derive`.** Add `zeroize = "=1.8.2"` and `zeroize_derive = "=1.4.3"` as direct `[dependencies]`, mirroring the existing `quote` / `syn` / `unicode-ident` MSRV pins (present only to force unified resolution; not used in application code). Both reach the graph transitively via `aes`'s `zeroize` feature and `secure-gate`. Without the pins a fresh dependency resolution on Rust 1.70 — as performed by any downstream consumer (this repo's `Cargo.lock` is not delivered to them) and by `cargo publish`'s verify build — floats `zeroize_derive` to `1.5.0`, which declares **edition 2024** (requires rustc 1.85) and fails to compile, silently breaking the advertised `rust-version = "1.70"`. Verified with `cargo publish --dry-run` on the 1.70 toolchain.
- **Security hardening — transient buffer hygiene** (no output changes; covered by the ACKDF known-answer and v0–v3 round-trip tests):
  - All AES block-cipher calls (`encrypt_block` / `decrypt_block`) now operate **in place inside secure-gate wrappers**, borrowing the wrapped buffer as a `GenericArray` via `from_mut_slice` instead of round-tripping block contents through unwrapped `aes::Block` stack copies. Decrypted plaintext-equivalent bytes and pre-encryption XOR blocks therefore never exist outside a zeroize-on-drop buffer, on any code path. Touches `encrypt_stream`, `encrypt_session_block`, `DecryptionContext::decrypt_cbc_loop`, and `extract_session_data`. No new dependencies.
  - `derive_ackdf_key` now finalizes each SHA-256 iteration directly into the secure-gate-wrapped hash state via `finalize_into_reset`, removing the per-iteration unwrapped `[u8; 32]` stack copies made by the former `hash_once` helper (helper deleted).
  - Known residual: the `Sha256` hasher's internal chaining state and block buffer cannot be explicitly wiped (`sha2` 0.10 exposes no zeroize hook; reset re-initializes but does not erase the block buffer). Documented on `derive_ackdf_key`.
- **Docs**: document the v0–v2 final-block-length ("modulo") byte as unauthenticated — inherent to the legacy AES Crypt wire format (the payload HMAC covers ciphertext only), so a tampered legacy file can silently gain or lose up to 15 trailing plaintext bytes. Noted in the crate-level Security Model, on `decrypt()`, and on `StreamConfig`. v3 is unaffected (plaintext length is recovered from PKCS#7 padding inside the authenticated ciphertext).

### Added

- **KDF setup-key aliases** in `aescrypt_rs::aliases`: `AckdfDerivedKey32` (v0/v1/v2 ACKDF) and `Pbkdf2DerivedKey32` (v3 PBKDF2) now name the 32-byte derived *setup* key distinctly from the AES-256 session key (`Aes256Key32`) it unwraps. Both are `Fixed<[u8; 32]>` (identical expansion to the type they replaced at the KDF call sites), so this is a pure clarity addition with no caller ripple. Also adds `ExtensionChunk256` (`SpanBuffer<256>`) naming the v2/v3 extension payload chunk.
- **Fuzz suite** (`fuzz/`): five cargo-fuzz (libFuzzer) targets — `decrypt_raw` (adversarial bytes → `decrypt()`), `roundtrip_v3` (valid file + mutations with an authentication oracle: any accepted output must equal the original plaintext), `roundtrip_legacy` (hand-built v0–v2 files continuously differential-tested against the read path; the tamper oracle tolerates the format's unauthenticated modulo byte — length may drift ≤ 15 bytes but the decrypted prefix may not), `stream_decrypt` (ring-buffer / trailer / PKCS#7 hammering), and `parsers` (header chain). Harness logic lives in a stable-compilable library with smoke tests (`cargo test --no-default-features --manifest-path fuzz/Cargo.toml`), so the wire-format builders are validated on any toolchain including the pinned 1.70; seed corpora are committed; a weekly + PR-triggered CI job (`.github/workflows/fuzz.yml`, also manually dispatchable) runs the campaign on Linux. The fuzz package is standalone with its own `Cargo.lock` and requires no changes to the root crate (all APIs it exercises are already public).

### Removed

- Unused public alias `HmacSha512` (`Hmac<Sha512>`) from `aescrypt_rs::aliases`. PBKDF2 constructs its HMAC-SHA512 internally; the alias had no callers.

## [0.2.0-rc.9] - 2026-05-10

### Changed

- Bump `secure-gate` pin to `=0.8.0-rc.9`.
- Flatten nested `with_secret_mut(|x| with_secret(|y| ...))` calls in the streaming I/O paths by introducing two `#[inline(always)]` helpers:
  - `utilities::read_until_full` — accumulate partial `Read::read` results until the buffer is full or EOF; replaces three open-coded read loops in `encryption::stream` and `decryption::stream::context`.
  - `DecryptionContext::write_at_head` — copy a source slice into the ring buffer at `head_index` and advance the index; replaces three copy-and-advance sites in `decrypt_cbc_loop`.
- **Comprehensive RustDoc audit** of every public item to make the crate ready for a clean `docs.rs` 0.2.0 build. Every public item now has a declarative first line plus structured `# Errors` / `# Panics` / `# Security` / `# Format` / `# Compatibility` / `# Thread Safety` / `# See also` sections in the canonical order:
  - `lib.rs` crate header gains Quick Start + Supported Formats matrix + Feature Flags + MSRV (1.70) + Security Model (decrypt-then-verify caveat preserved on `decrypt()`) + Errors overview.
  - `error.rs` gains a variant→producing-API table and per-variant trigger / message-stability notes.
  - `header.rs`, `kdf/{ackdf,pbkdf2}.rs`, and the `encryption` / `decryption` module roots gain v0–v3 layout tables and `# Security` pointers.
  - The previously undocumented public surface (`encryption::{write_octets, write_header, write_extensions, write_iterations, write_public_iv, write_hmac, encrypt_stream}` and `decryption::stream::versions::{decrypt_ciphertext_stream, StreamConfig}`) is fully documented.
  - Three intra-doc-link blockers (`crate::encrypt` / `crate::decrypt` ambiguity) and a misleading "Panics on EOF" claim on `read_exact_span` are fixed.
  - Constants get explicit units (iterations, version) and security guidance referencing `DEFAULT_PBKDF2_ITERATIONS`.
  - `xor_blocks` records the MSRV-1.70 reason it is `pub fn`, not `pub const fn`.
- `Cargo.toml` `[package.metadata.docs.rs]`: replace the non-functional `branch = "main"` key (not a recognized docs.rs metadata key) with `all-features = true`. Inert today (the crate defines no Cargo features) but ensures docs.rs auto-renders any feature added later.
- Apply `#[doc(hidden)]` to `encryption::write_octets` — the only writer in the v3 header suite that does not encode AES Crypt structure (it is a thin wrapper over `Write::write_all`). The function stays `pub` for any caller already using it; only its docs.rs page is suppressed.
- Tighten visibility of `decryption::stream::context::DecryptionContext` (struct + 6 fields + 4 methods) and `decryption::stream::trailer::{extract_hmac_simple, extract_hmac_scattered, write_final_modulo, write_final_pkcs7}` from `pub` to `pub(crate)`. These items live inside `pub(crate) mod` declarations so their effective visibility was already crate-private; the change makes the source truthful and turns any future stray `pub use` of these items into a compile error instead of a silent SemVer expansion.

No public API changes. No algorithmic changes. Continues to route normal in-crate access through `with_secret*` so the `expose_secret*` escape hatch remains FFI-only.

### Added

- `rust-toolchain.toml` — pins the default toolchain to 1.70 (`profile = "minimal"`, components `cargo`, `rustc`, `rust-std`, `clippy`, `rustfmt`). Bare `cargo` now uses 1.70 in this repo; use `cargo +stable …` to verify against newer toolchains.
- `.cargo/config.toml` — sets `resolver.incompatible-rust-versions = "fallback"`. Inert on cargo 1.70 (silently ignored); becomes active on cargo 1.84+ and will let many of the `=` pins in `Cargo.toml` be relaxed once MSRV is raised past 1.84.

## [0.2.0-rc.8] - 2026-03-30

### MSRV, edition, and `Cargo.toml` / `Cargo.lock` pins (Rust 1.70)

**Policy:** `rust-version = "1.70"` and **edition 2021** in `Cargo.toml`. CI and local checks should include:

```bash
rustup toolchain install 1.70 --profile minimal
cargo +1.70 test --all-features
cargo +1.70 bench --no-run
```

**Why so many `=` pins:** Fresh `cargo update` on an unpinned tree commonly selects crate versions whose _declared_ `rust-version` is **1.71+**, **1.80+**, or **1.85+**. `cargo +1.70` then fails before or during compile with errors naming the offending package (e.g. “requires rustc 1.71 or newer”). The pins below are **direct dependencies** in `Cargo.toml` only to **force unified resolution**; they are not used in application code.

#### Runtime `[dependencies]` pins

| Crate           | Pinned version | Typical failure if unpinned               | Notes                                                                |
| --------------- | -------------- | ----------------------------------------- | -------------------------------------------------------------------- |
| `quote`         | `=1.0.44`      | `quote` 1.0.45+ → **rustc 1.71+**         | Transitive: `serde_derive`, `thiserror-impl`, `zeroize_derive`, etc. |
| `syn`           | `=2.0.114`     | `syn` 2.0.115+ → **rustc 1.71+**          | Same proc-macro graph as `quote`.                                    |
| `unicode-ident` | `=1.0.22`      | `unicode-ident` 1.0.23+ → **rustc 1.71+** | Pulled by `syn` / proc-macro stack.                                  |

#### Dev / bench `[dev-dependencies]` pins

| Crate         | Pinned version           | Typical failure if unpinned                                                                                                      | Notes                                                                                                                                                            |
| ------------- | ------------------------ | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `criterion`   | `0.4` (+ `html_reports`) | **0.5+** → `clap` 4.x → **clap 4.6** (edition 2024, **rustc 1.85**). **0.7** → crate `rust-version` **1.80** + same `clap` risk. | Dev-deps are built for integration tests even when tests do not `use` Criterion. **0.4** uses **clap 3.2.x**. Matches secure-gate’s own Criterion 0.4 dev usage. |
| `rayon`       | `=1.10.0`                | **1.11.0** requires `rayon-core` **^1.13.0** only.                                                                               | Must be paired with `rayon-core` pin.                                                                                                                            |
| `rayon-core`  | `=1.12.1`                | **1.13.0** → **rustc 1.80+**.                                                                                                    | Criterion default features pull rayon.                                                                                                                           |
| `zmij`        | `=1.0.19`                | **1.0.20+** → **rustc 1.71+**.                                                                                                   | Transitive: **`serde_json`** (dev).                                                                                                                              |
| `half`        | `=2.4.1`                 | **2.5.0+** / **2.7.x** → **rustc 1.81+**.                                                                                        | Transitive: **`ciborium-ll`** ← **`criterion`**.                                                                                                                 |
| `winapi-util` | `=0.1.10`                | **0.1.11** allows **`windows-sys` 0.61** → **`windows-link`** → **rustc 1.71+**.                                                 | Transitive: **`walkdir`** ← **`criterion`**. **0.1.10** keeps **`windows-sys` ≤ 0.60** (no `windows-link`).                                                      |

**`Cargo.lock`:** After changing pins, run `cargo +1.70 update` (or targeted `cargo +1.70 update -p <crate>`) and commit the lockfile so reproducible builds match the table above.

#### Source change for 1.70 (not a dependency pin)

- **`utilities::xor_blocks`**: `pub const fn` → **`pub fn`** — mutable references in `const fn` for this pattern are **not** available on **rustc 1.70** (later stabilization). Behavior unchanged for callers.

#### Reimplementation checklist (if pins or MSRV are edited)

1. Set `[package] rust-version` and `edition` to the intended toolchain.
2. Remove or adjust `=` lines in `Cargo.toml` in small groups (proc-macro trio → Criterion → Rayon pair → zmij / half / winapi-util).
3. Run `cargo +<toolchain> update` and fix any resolver conflicts.
4. Run **`cargo +<toolchain> test --all-features`** and **`cargo +<toolchain> bench --no-run`**.
5. Update this changelog section and the banner comment in `Cargo.toml` if versions or reasons change.

---

## [0.2.0-rc.7] - 2026-03-23

> **Superseded — read with [0.2.0-rc.8] before believing any of this.** The MSRV 1.85,
> edition 2024, `secure-gate` 0.9 and criterion 0.7 changes announced below were **reverted**
> one week later by `1b742f4` (2026-03-30), which returned the crate to MSRV 1.70 / edition
> 2021 / `secure-gate` 0.8 / criterion 0.4 and added the `=` pin stack. That revert was never
> written up, so for six releases this section described a state the manifest contradicted.
> All four changes were re-landed deliberately in **[0.2.0-rc.11]**.

### Note

- Waiting on secure-gate stable release to make v0.2.0 stable release.

### Breaking Changes

- **Minimum supported Rust version (MSRV) is now 1.85** (previously 1.75). Projects or CI pinned to older toolchains must upgrade rustc.

### Changed

- **Rust edition 2024** — `edition = "2024"` in `Cargo.toml` (no source rewrites needed in this crate; `#![forbid(unsafe_code)]` and I/O `match read` patterns avoid typical edition-2024 migration hazards).
- **`secure-gate`** updated to **`=0.9.0-rc.2`** (exact pin); refresh **`Cargo.lock`** for new transitive versions (e.g. `getrandom` 0.4, `rand` 0.10). No public API changes were required in this codebase for the 0.9 upgrade.
- **`criterion`** (dev-dependency) held at **0.7** — **criterion 0.8.x** declares **rustc 1.86+**, which would exceed the declared MSRV 1.85. Benchmarks remain on Criterion 0.7 until MSRV is raised or criterion’s MSRV aligns.
- **Decryption stream** (`decrypt_ciphertext_stream` / trailer): factored repeated payload HMAC verification into `verify_payload_hmac`; rewrote v1/v2 `extract_hmac_scattered` to use wrap-around ring indexing (`% 64`) like `extract_hmac_simple` instead of slice copies that relied on an implicit `tail_index` alignment invariant; clarified PKCS#7 final-block validation and trailer module comments. **No intentional on-wire or output behavior change** for valid `.aes` files.
- **Encryption** (`encrypt`, `encrypt_stream`, `write`, `mod`): removed stale development comments from source; HMAC construction now uses explicit `.expect(...)` messages (aligned with the decryption path); removed dead commented-out `encrypt_fixed_session` stubs from `encryption/mod.rs`.
- **Tests** (`vector_tests`): removed duplicate deterministic v3 round-trip from `roundtrip_all_versions`, dropped redundant empty-input size, tightened comments and `DeterministicVector` field visibility — same coverage, less noise.

### Added

- **README**: MSRV badge (shields.io) aligned with `rust-version = "1.85"`.

## [0.2.0-rc.6] - 2026-03-21

### Breaking Changes

- Removed optional crate features `zeroize` and `rand`. The library always enables `aes`’s `zeroize` integration, always enables secure-gate `rand` and `ct-eq`, uses constant-time comparisons unconditionally, and always compiles `encrypt()` with CSPRNG-backed IV/key generation. Drop `--no-default-features` / `--features zeroize` / `--features rand` from downstream manifests.

### Security

- **Streaming encryption (`encrypt_stream`)**: Read plaintext in a loop until each 16-byte block is full (or EOF). A single short `Read::read` is no longer treated as end-of-file, which could have truncated ciphertext silently (AUDIT_020RC6 H1).
- **Streaming decryption (`decrypt_cbc_loop`)**: Accumulate the 48-byte bootstrap read and each 16-byte ciphertext block the same way, so stingy readers (sockets, pipes, test adapters) no longer skip the CBC loop or mis-handle blocks (AUDIT_020RC6 H2).
- **Header parsing**: For file versions 1–3, the reserved byte after the version must be `0x00`; non-zero values are rejected (AUDIT_020RC6 M1).
- **Extensions**: Header extension parsing is capped at 256 extensions to bound work on malicious inputs (AUDIT_020RC6 L5).

### Fixed

- Unified v3 PKCS#7 padding error text to `v3: invalid PKCS#7 padding` in both validation paths (AUDIT_020RC6 L1).
- PBKDF2 iteration count `0` is clamped to `1` consistently in `Pbkdf2Builder::with_iterations` and low-level derivation (AUDIT_020RC6 M3).
- Documentation: `decrypt()` now documents streaming output before HMAC verification (discard output on error), empty-password behavior vs `encrypt()`, corrected `xor_blocks` documentation (panics instead of misleading UB wording), and an ACKDF note on SHA-256 state not being explicitly zeroized (AUDIT_020RC6 H3, L2, L3, L4).
- `Cargo.toml`: inline comment documenting the pre-release `secure-gate` pin (AUDIT_020RC6 M2); removed unused direct `rand` dependency (AUDIT_020RC6 L6).
- Typo fix in crate-level docs in `lib.rs` (AUDIT_020RC6 L8).
- Tests: stingy-reader encrypt/decrypt round-trips, reserved-byte rejection, extension limit, and updated PKCS#7 assertion (AUDIT_020RC6 test plan).

### Changed

- Updated `secure-gate` dependency to v0.8.0-rc.1 and migrated all trait imports from `ExposeSecret`/`ExposeSecretMut` to `RevealSecret`/`RevealSecretMut` (secure-gate 0.8 rename). Import `ConstantTimeEq` where `.ct_eq()` is used on `Fixed` wrappers.
- Documentation: constant-time equality is described via secure-gate’s [`ConstantTimeEq`](https://docs.rs/secure-gate/latest/secure_gate/trait.ConstantTimeEq.html) trait (`ct-eq` feature), not the removed `SecureConversionsExt` / conversions-module path.

## [0.2.0-rc.1 - rc.5] - 2026-02-02

**Clean slate release**: Complete API redesign focused on core encryption/decryption functionality. All non-essential features have been removed for a minimal, focused library.

**Thread Safety**: All public functions are thread-safe (`Send + Sync`). The library has no shared mutable state, making all operations safe for concurrent use from multiple threads, async runtimes, and custom cancellation implementations.

### Breaking Changes

- **Complete removal of conversion functionality**: Deleted `convert_to_v3()` function and entire `convert` module. No migration path provided - this is a clean break.
- **Complete removal of batch operations**: Deleted `batch_ops` module, `encrypt_batch()`, `decrypt_batch()` functions, and `batch-ops` feature. Removed `rayon` dependency.
- **Module reorganization**: Renamed `decryptor` → `decryption`, `encryptor` → `encryption` (aligns with Rust naming conventions for process/domain modules).
- Replaced all short aliases with explicit, size-tagged CamelCase names (e.g., `Aes256Key` → `Aes256Key32`, `Iv16` remains, `EncryptedSessionBlock48` unchanged).
- Random aliases now size-tagged (e.g., `RandomAes256Key32`).
- Public API in `lib.rs` completely redesigned with minimal, focused exports.

### Security

- **Fixed timing attack vulnerabilities**: All HMAC comparisons now use constant-time operations via `secure-gate`'s `ct_eq()` method.
  - Session HMAC verification uses constant-time comparison.
  - Stream HMAC verification (v0, v1/v2, v3) uses constant-time comparison.
- **Fixed PKCS#7 padding validation timing leak**: Padding validation now always compares a fixed 16-byte block instead of variable-length slices, preventing timing attacks that could reveal padding values.
- All constant-time operations use `secure-gate::conversions::SecureConversionsExt::ct_eq()`, which leverages `subtle::ConstantTimeEq` internally.

### Added

- Generic `SpanBuffer<const N: usize>` as secure stack buffer (alias to `secure-gate::Fixed<[u8; N]>`).
- Strongly-typed sub-types of `SpanBuffer` for semantic clarity: `Block16`, `Trailer32`, `Trailer33`, `InitialRead48`, `Pbkdf2HashState32`, `Pbkdf2DerivedKey32`, `AckdfHashState32`.
- **`Pbkdf2Builder`**: Fluent builder API for PBKDF2 key derivation with sensible defaults (300k iterations, random salt).
- Comprehensive rust-doc documentation for all public modules and functions.
- **Thread safety documentation**: All public functions documented as thread-safe with examples for threaded usage, async runtimes, and cancellation patterns.
- `PBKDF2_MIN_ITER`, `PBKDF2_MAX_ITER`, `DEFAULT_PBKDF2_ITERATIONS`, and `AESCRYPT_LATEST_VERSION` constants for consistent validation and configuration.
- Advanced API access via module paths: `decryption::extract_session_data()`, `decryption::StreamConfig`, `encryption::derive_setup_key()`, and other low-level functions for custom flows.
- Utility functions: `utilities::utf8_to_utf16le()` for legacy password encoding, `utilities::xor_blocks()` for block operations.

### Changed

- **Module reorganization**: Renamed `src/decryptor/` to `src/decryption/` and `src/encryptor/` to `src/encryption/` for better alignment with Rust naming conventions.
- Renamed `utils.rs` to `utilities.rs` and `consts.rs` to `constants.rs` for module naming consistency.
- Moved `derive_setup_key` from `encryption/write.rs` to `encryption/session.rs` for better cohesion.
- Hardened ACKDF temporary hash buffer with `AckdfHashState32`.
- Updated all internal code, tests, and benchmarks to use new alias names.
- Renamed `src/decryption/stream/utilities.rs` to `src/decryption/stream/trailer.rs` for better clarity.
- Enhanced KDF iteration validation with consistent bounds checking using `PBKDF2_MIN_ITER` constant.
- `Pbkdf2Builder` now uses `DEFAULT_PBKDF2_ITERATIONS` (300,000) as the default iteration count.
- Updated `secure-gate` dependency to v0.7.0-rc.14, incorporating major breaking changes: transitioned random generation from deprecated aliases to `Fixed::from_random()` methods, updated HMAC verification to use wrapper `.ct_eq()` methods for constant-time comparisons on secure types, adapted all code for the new exposure API (existing `.expose_secret()` calls remain compatible), removed auto-`Clone` from wrappers requiring explicit `CloneableType` markers (added manual `Clone` impl to `Pbkdf2Builder`), updated import paths for `ExposeSecret`/`ExposeSecretMut` traits, and adjusted type conversions for session data copying.
- Gated `ct_eq` operations behind the `zeroize` feature and made `rand` feature optional.
- Moved test-only dependencies to `[dev-dependencies]`.
- Code formatting and improved readability in encryption modules.
- Removed all references to deprecated/removed functionality from documentation and examples.

### Removed

- **`convert` module**: Completely deleted. All file conversion functionality removed (`convert_to_v3()` and all related code).
- **`batch_ops` module**: Completely deleted. All parallel batch processing functionality removed (`encrypt_batch()`, `decrypt_batch()`, and all related code).
- **Dependencies**: Removed `pipe` and `rayon` dependencies (no longer needed).
- **Features**: Removed `batch-ops` feature flag entirely.
- Unused or redundant aliases (e.g., `PrevCiphertextBlock16` replaced by `Block16`).
- `encrypt_with_fixed_session` function and associated deterministic encryption test file.
- All test files and benchmarks related to removed functionality.

### Fixed

- Resolved HMAC constructor ambiguity in session extraction.
- Fixed compiler warnings and disabled `ai_assumptions_tests`.
- Removed useless conversions (clippy warnings).
- Cleaned up `.gitignore` by removing redundant patterns.

**Result**: Clean, minimal API focused solely on core encryption/decryption operations.

**API Structure**:

- **Root level**: `encrypt()`, `decrypt()`, `read_version()`, `AescryptError`, `Pbkdf2Builder`, and KDF functions (`derive_ackdf_key()`, `derive_pbkdf2_key()`)
- **Module access**: Advanced users can access lower-level functions via `decryption::*` and `encryption::*` module paths
- **Utilities**: `utilities::utf8_to_utf16le()`, `utilities::xor_blocks()` for custom implementations
- **Constants**: All configuration constants available via `constants::*` module

All tests (including 63 vectors) pass with and without `zeroize`. The library is now streamlined with no legacy baggage - a fresh start for v0.2.0.

## [0.1.6] - 2025-12-03

### Features

- Added `convert_to_v3_ext` — supports separate old/new passwords and **256-bit random password generation**
  - `new_password = None` → generates secure 64-char hex password (256-bit entropy)
  - Uses `RandomPassword32::random_hex()` (secure-gate v0.5.10 best practice)

### Deprecations

- Soft-deprecated `convert_to_v3` (since 0.1.6)
  - Still fully supported and backward compatible
  - Thin wrapper added so old code keeps compiling with a helpful warning
  - Will be removed in v1.0

### Internal

- All new code uses `PasswordString` and `RandomPassword32` aliases
- No breaking changes — safe upgrade for all users

## [0.1.5] - 2025-12-03

### Added

- **Quick version detection**: New `read_version<R: Read>() -> Result<u8, AescryptError>` for header-only file checks (#17)  
  → Reads just 3–5 bytes to extract/validate version (0–3) + magic ("AES")  
  → Errors on invalid magic, short files, or bad reserved bytes  
  → Useful for batch validation, legacy detection, or CLI tools
  - No crypto/KDF deps, <1μs per file
  - 100% tested against all 63 official v0–v3 vectors + edges (invalid/short/malformed)
  - Closes #17

### Changed

- **Upgraded `secure-gate` to v0.5.10 and adopted its new zero-cost random aliases** (#42)  
  → All cryptographically secure random values (`public_iv`, `session_iv`, `session_key`) are now created with the brand-new `RandomIv16::new()` and `RandomAes256Key::new()` types introduced in secure-gate 0.5.10
  - Replaces the previous `Iv16::random()` / `Aes256Key::random()` calls
  - Zero-cost, panic-on-failure, thread-local `OsRng` (exactly the same underlying implementation)
  - Cleaner, more explicit intent at the call site
  - No allocation, no behavior change, no performance regression (benchmarks unchanged)

### Maintenance

- Added the new `RandomIv16` and `RandomAes256Key` aliases to `src/aliases/mod.rs`
- Minor import tidy-up in `encrypt.rs` – removed unused `SecureRandomExt` re-export

## [0.1.4] – 2025-11-29

### Security

- Removed `convert_to_v3_to_vec` entirely. It allocated the entire plaintext in a `Vec<u8>`,
  violating the streaming guarantee and creating unnecessary memory-exposure risk.
  Use `convert_to_v3` with any `Write` (including `Vec<u8>` if you really need it).

## [0.1.3] - 2025-11-29

### Added

- **`convert_to_v3_to_vec`** – new convenience function that converts legacy v0/v1/v2 files to v3 and returns an owned `Vec<u8>`  
  This removes the prior `'static` mutable writer requirement, which complicated testing and one-off conversions.  
  Internally uses `thread::scope` for safe, zero-cost streaming (no `Box::leak`, no `unsafe`, no extra cloning).  
  Greatly improves ergonomics for downstream crates like `encrypted-file-vault`.

### Fixed

- Lifetime and borrow-checker issues when using `convert_to_v3` with stack-allocated buffers (the root cause of many test failures).

### Documentation

- Added detailed comments and examples for the new `convert_to_v3_to_vec` API.

## [0.1.2] – 2025-11-28

### Fixed

- Fixed error propagation in `convert_to_v3`: decryption errors are no longer masked by the background encryption thread. Failures now surface correctly and immediately.

### Maintenance

- Ran `cargo machete` and removed unused dependencies.

## [0.1.1] - 2025-11-27

### Changed

- **Upgraded `secure-gate` to v0.5.7** and enabled its new `rand` feature  
  → All cryptographically secure random values (`Aes256Key`, `Iv16`, salts, etc.) are now generated with `SecureRandomExt::random()` from `secure-gate`
  - Removes the duplicated RNG implementation (`src/crypto/rng.rs` → deleted)
  - Zero-cost, thread-local `OsRng`, lazy-initialized
  - Panics on RNG failure (high-assurance crypto standard)
  - No behavior or performance regression — benchmarks remain identical (>160 MiB/s encrypt, >170 MiB/s decrypt)

### Fixed

- Minor internal clean-ups and import tidy-ups after the RNG migration

### Documentation

- Updated dependency list and feature explanations in `README.md` to reflect the new `secure-gate` version

No breaking changes — fully backward compatible with 0.1.0.
All 100+ tests (including v0–v3 round-trips and deterministic vectors) continue to pass.

## [0.1.0] - 2025-11-27

### Added

- **Initial public release** – full-featured, production-ready implementation of the AES Crypt file format (v0–v3)
- Full **read support** for all official versions (v0, v1, v2, v3)
- Full **write support** for modern **v3** format only (PBKDF2-SHA256, PKCS#7 padding, UTF-8 passwords, proper session key encryption)
- High-level API: `encrypt()` and `decrypt()` with `std::io::Read`/`Write` streaming
- `convert_to_v3()` for seamless migration of legacy files to modern v3 format
- Batch processing API: `encrypt_batch()` and `decrypt_batch()` with optional Rayon parallelism (via `batch-ops` feature)
- Secure memory handling via [`secure-gate`](https://github.com/Slurp9187/secure-gate) v0.5.6+ with full `zeroize` integration (enabled by default)
- Constant-memory streaming decryption using a 64-byte ring buffer (no heap allocations during bulk processing)
- Comprehensive test suite:
  - 100% passing round-trip tests against official AES Crypt v0–v3 reference files
  - Deterministic v3 test vectors with known public IV, session IV, and session key
  - KDF edge-case tests (ACKDF, PBKDF2, unicode passwords, empty inputs)
- Benchmark suite using Criterion.rs (`cargo bench`) with realistic 1 KiB → 10 MiB workloads
- Detailed documentation and examples in `README.md`
- CI workflow (GitHub Actions) with full test + bench matrix

### Security

- All sensitive values (keys, IVs, passwords) wrapped in `secure-gate` types
- Automatic zeroing on drop via `zeroize` (default feature)
- No `unsafe` code in the core encryption/decryption paths when `zeroize` is enabled
- PBKDF2 iteration count bounds enforced (1 to 5,000,000)
- Default recommended 300,000 iterations (~180 ms on i7-10510U)

### Performance

- Real-world benchmarks on Intel i7-10510U (4c/8t, 16 GB RAM, Windows 11):
  - Decrypt 10 MiB → **~171 MiB/s**
  - Encrypt 10 MiB (with KDF) → **~160 MiB/s**
  - Full round-trip 10 MiB → **~76 MiB/s**
- Expect **>1 GiB/s** on modern desktop CPUs and Apple Silicon

### Notes

- This release is intentionally **v3-only on write** — legacy v0–v2 formats are supported for decryption only.
- The library is **independent** and contains **no code** from the original AES Crypt C++ implementation.

This is the first stable, crate-publishable version. Ready for `cargo publish`!

---

**aescrypt-rs** – Fast, safe, and future-proof AES Crypt in Rust.
