//! `tests/official_cli_tests.rs`
//! Interoperability with the official AES Crypt command-line tool
//! (`aescrypt`, from aescrypt.com).
//!
//! Two halves:
//!
//! - **Read tests**, run everywhere: files the official CLI wrote, frozen in
//!   `tests/fixtures/official/` (see the README there), must decrypt to their
//!   plaintext byte for byte, and must fail cleanly under a wrong password or
//!   a flipped byte.
//! - **Write tests**, opt-in: `#[ignore]`d, because the official CLI is
//!   licensed and is not installed in CI. On a machine that has it:
//!
//!   ```text
//!   $env:AESCRYPT_BIN = 'C:\Program Files\AES Crypt\aescrypt.exe'
//!   cargo test --test official_cli_tests -- --ignored
//!   ```
//!
//!   They encrypt with this crate and decrypt with the official CLI, and the
//!   other way round, over the fixtures' sizes and passwords plus a fresh
//!   multi-MiB file.

// Test crate: helpers and fixtures are explained by the tests that use them.
#![allow(clippy::missing_docs_in_private_items)]

use aescrypt_rs::aliases::{Aes256Key32, Iv16};
use aescrypt_rs::constants::DEFAULT_PBKDF2_ITERATIONS;
use aescrypt_rs::{AescryptError, decrypt, decrypt_verified, encrypt, read_version, verify};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::{SESSION_IV, SESSION_KEY, encrypt_with_fixed_session_and_extensions, pattern};

/// The official CLI's default PBKDF2 iteration count (`aescrypt -h`).
const OFFICIAL_DEFAULT_ITERATIONS: u32 = 300_000;

/// The `CREATED_BY` value every fixture carries.
const FIXTURE_CREATED_BY: &[u8] = b"aescrypt_cli 4.0.2.0";

/// The two passwords the fixtures use.
const ASCII_PASSWORD: &str = "official fixture";
const UTF8_PASSWORD: &str = "pässwörd-日本-🔑";

/// Fixture plaintext sizes: empty, one byte, around the 16-byte block, and
/// three 64 KiB read spans plus one byte, which crosses span boundaries and
/// ends inside a span. A larger frozen file reaches no other code and would
/// only grow the published crate.
const FIXTURE_SIZES: &[usize] = &[0, 1, 15, 16, 17, 3 * 64 * 1024 + 1];

/// Write-test sizes: the fixture sizes plus a multi-MiB file, made fresh on
/// each run, so it costs nothing in the repository.
const SIZES: &[usize] = &[0, 1, 15, 16, 17, 3 * 64 * 1024 + 1, 2 * 1024 * 1024 + 1];

/// Iterations used for fresh files in the write tests.
const WRITE_ITERATIONS: u32 = 1000;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/official")
}

/// One row of `manifest.tsv`.
struct Fixture {
    file: String,
    plaintext_len: usize,
    /// `None`: made with the CLI's default.
    iterations: Option<u32>,
    /// SHA-256 of the committed `.aes` file, lowercase hex; `-` for a row
    /// whose file has not been made yet.
    sha256: String,
    password: String,
}

impl Fixture {
    fn bytes(&self) -> Vec<u8> {
        let path = fixture_dir().join(&self.file);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn iterations(&self) -> u32 {
        self.iterations.unwrap_or(OFFICIAL_DEFAULT_ITERATIONS)
    }
}

fn manifest() -> Vec<Fixture> {
    let text = std::fs::read_to_string(fixture_dir().join("manifest.tsv")).expect("manifest.tsv");
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.splitn(5, '\t').collect();
            assert_eq!(f.len(), 5, "manifest.tsv row {l:?}");
            Fixture {
                file: f[0].to_string(),
                plaintext_len: f[1].parse().expect("manifest.tsv plaintext_len"),
                iterations: match f[2] {
                    "default" => None,
                    n => Some(n.parse().expect("manifest.tsv iterations")),
                },
                sha256: f[3].to_string(),
                password: f[4].to_string(),
            }
        })
        .collect()
}

/// The fixtures that use an explicit low iteration count: the slow
/// default-iterations fixture is decrypted once, not once per mutation.
fn fast_fixtures() -> Vec<Fixture> {
    manifest()
        .into_iter()
        .filter(|f| f.iterations.is_some())
        .collect()
}

/// Byte ranges of a v3 header, as the format defines them.
struct V3Layout {
    /// Each extension as (identifier, value), split at the first NUL.
    extensions: Vec<(Vec<u8>, Vec<u8>)>,
    iterations_at: usize,
    public_iv_at: usize,
    session_block_at: usize,
    session_hmac_at: usize,
    payload_at: usize,
}

/// Parses a v3 header independently of the crate's reader.
fn parse_v3(file: &[u8]) -> V3Layout {
    assert_eq!(
        &file[..5],
        b"AES\x03\x00",
        "v3 magic, version and reserved byte"
    );
    let mut at = 5;
    let mut extensions = Vec::new();
    loop {
        let len = u16::from_be_bytes([file[at], file[at + 1]]) as usize;
        at += 2;
        if len == 0 {
            break;
        }
        let ext = &file[at..at + len];
        let nul = ext.iter().position(|&b| b == 0).unwrap_or(ext.len());
        extensions.push((
            ext[..nul].to_vec(),
            ext.get(nul + 1..).unwrap_or(&[]).to_vec(),
        ));
        at += len;
    }
    V3Layout {
        extensions,
        iterations_at: at,
        public_iv_at: at + 4,
        session_block_at: at + 20,
        session_hmac_at: at + 68,
        payload_at: at + 100,
    }
}

fn iterations_in(file: &[u8], layout: &V3Layout) -> u32 {
    let at = layout.iterations_at;
    u32::from_be_bytes(file[at..at + 4].try_into().unwrap())
}

// ─────────────────────────────────────────────────────────────────────────────
// Read tests: the frozen fixtures
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn manifest_lists_every_fixture_and_no_other() {
    let mut listed: Vec<String> = manifest().into_iter().map(|f| f.file).collect();
    let mut on_disk: Vec<String> = std::fs::read_dir(fixture_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".aes"))
        .collect();
    listed.sort();
    on_disk.sort();
    assert_eq!(listed, on_disk);
}

/// The hashes are what ties each file to the official CLI: without them a
/// fixture regenerated by this crate, or swapped for any other valid file,
/// would pass every read test and the suite would only round-trip itself.
#[test]
fn fixtures_match_their_recorded_sha256() {
    use sha2::{Digest, Sha256};
    for f in manifest() {
        let actual = hex::encode(Sha256::digest(f.bytes()));
        assert_eq!(
            actual, f.sha256,
            "{}: SHA-256 differs from manifest.tsv; a committed fixture must not change",
            f.file
        );
    }
}

#[test]
fn manifest_covers_the_required_cases() {
    let m = manifest();
    for &len in FIXTURE_SIZES {
        assert!(
            m.iter()
                .any(|f| f.plaintext_len == len && f.password == ASCII_PASSWORD),
            "no ASCII-password fixture of {len} bytes"
        );
    }
    assert!(m.iter().any(|f| !f.password.is_ascii()));
    assert!(m.iter().any(|f| f.iterations.is_none()));
}

/// The frozen fixtures encrypt `pattern(len)` as it was when they were made
/// (README.md); a change to `pattern` must not pass as a decrypt failure.
#[test]
fn plaintext_pattern_is_the_documented_one() {
    assert_eq!(
        hex::encode(pattern(17)),
        "001f3e5d7c9bbad9f81736557493b2d1f0"
    );
}

#[test]
fn official_fixtures_decrypt_to_their_plaintext() {
    for f in manifest() {
        let file = f.bytes();
        let expected = pattern(f.plaintext_len);

        let mut out = Vec::new();
        decrypt(Cursor::new(&file), &mut out, &f.password)
            .unwrap_or_else(|e| panic!("{}: decrypt: {e}", f.file));
        assert!(out == expected, "{}: decrypt plaintext differs", f.file);

        let mut out = Vec::new();
        decrypt_verified(Cursor::new(&file), &mut out, &f.password)
            .unwrap_or_else(|e| panic!("{}: decrypt_verified: {e}", f.file));
        assert!(
            out == expected,
            "{}: decrypt_verified plaintext differs",
            f.file
        );
    }
}

#[test]
fn official_fixtures_verify() {
    for f in fast_fixtures() {
        let outcome = verify(Cursor::new(f.bytes()), &f.password)
            .unwrap_or_else(|e| panic!("{}: verify: {e}", f.file));
        assert_eq!(outcome.version, 3, "{}: version", f.file);
        assert_eq!(
            outcome.plaintext_len, f.plaintext_len as u64,
            "{}: plaintext_len",
            f.file
        );
        assert!(
            outcome.length_authenticated(),
            "{}: v3 authenticates its length",
            f.file
        );
    }
}

#[test]
fn official_fixture_headers_read_as_written() {
    for f in manifest() {
        let file = f.bytes();
        assert_eq!(read_version(Cursor::new(&file)).unwrap(), 3, "{}", f.file);
        let layout = parse_v3(&file);
        assert_eq!(
            layout.extensions,
            vec![(b"CREATED_BY".to_vec(), FIXTURE_CREATED_BY.to_vec())],
            "{}: extensions",
            f.file
        );
        assert_eq!(iterations_in(&file, &layout), f.iterations(), "{}", f.file);
        // PKCS#7 always adds 1..=16 bytes, then the 32-byte payload HMAC.
        let payload = file.len() - layout.payload_at;
        assert_eq!(
            payload,
            (f.plaintext_len / 16 + 1) * 16 + 32,
            "{}: payload",
            f.file
        );
    }
}

#[test]
fn official_fixtures_reject_a_wrong_password() {
    for f in fast_fixtures() {
        let mut out = Vec::new();
        let err = decrypt_verified(Cursor::new(f.bytes()), &mut out, "wrong password").unwrap_err();
        assert!(
            matches!(err, AescryptError::SessionAuthFailed),
            "{}: expected SessionAuthFailed, got {err:?}",
            f.file
        );
        assert!(
            out.is_empty(),
            "{}: wrote output on a wrong password",
            f.file
        );
    }
}

#[test]
fn official_fixtures_reject_a_flipped_byte() {
    for f in fast_fixtures() {
        let file = f.bytes();
        let l = parse_v3(&file);
        let last = file.len() - 1;
        // Every authenticated region. The extension section is not covered by
        // either HMAC in the format, so flipping a byte there is not an error.
        let cases: [(&str, usize); 6] = [
            ("iteration count", l.iterations_at + 3),
            ("public IV", l.public_iv_at),
            ("encrypted session block", l.session_block_at + 47),
            ("session HMAC", l.session_hmac_at),
            ("ciphertext", l.payload_at),
            ("payload HMAC", last),
        ];
        for (region, at) in cases {
            let mut bad = file.clone();
            bad[at] ^= 0x01;
            let mut out = Vec::new();
            let err = decrypt_verified(Cursor::new(&bad), &mut out, &f.password).unwrap_err();
            let expected_session = at < l.payload_at;
            let ok = if expected_session {
                matches!(err, AescryptError::SessionAuthFailed)
            } else {
                matches!(err, AescryptError::PayloadAuthFailed)
            };
            assert!(ok, "{}: flipped {region} (byte {at}) gave {err:?}", f.file);
            assert!(out.is_empty(), "{}: flipped {region}: wrote output", f.file);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Header extensions this crate can write
// ─────────────────────────────────────────────────────────────────────────────
//
// `encrypt` writes no extensions, and that default does not change. Files
// with extensions are built here through the crate's own write helpers, to
// show the reader accepts them and (in the opt-in tests) that the official
// CLI does too.

/// One extension record: big-endian length, then `identifier NUL value`.
fn extension(identifier: &[u8], value: &[u8]) -> Vec<u8> {
    let mut body = identifier.to_vec();
    body.push(0);
    body.extend_from_slice(value);
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

/// Extension sections to write, each without the terminator.
fn extension_sets() -> Vec<(&'static str, Vec<u8>)> {
    let created_by = extension(b"CREATED_BY", b"aescrypt-rs tests");
    // The spec's reserved space: an empty identifier and a zeroed value.
    let container = {
        let mut c = 128u16.to_be_bytes().to_vec();
        c.extend_from_slice(&[0u8; 128]);
        c
    };
    let custom = extension(b"x-aescrypt-rs", "test value ✓".as_bytes());
    vec![
        ("none", Vec::new()),
        ("CREATED_BY", created_by.clone()),
        (
            "CREATED_BY + container",
            [created_by.clone(), container.clone()].concat(),
        ),
        (
            "CREATED_BY + custom + container",
            [created_by, custom, container].concat(),
        ),
    ]
}

fn file_with_extensions(extensions: &[u8], password: &str, plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encrypt_with_fixed_session_and_extensions(
        Cursor::new(plaintext),
        &mut out,
        password,
        WRITE_ITERATIONS,
        &Iv16::new([0x5a; 16]),
        &Iv16::new(SESSION_IV),
        &Aes256Key32::new(SESSION_KEY),
        extensions,
    )
    .unwrap();
    out
}

#[test]
fn encrypt_writes_no_extensions() {
    let mut file = Vec::new();
    encrypt(Cursor::new(b"x"), &mut file, ASCII_PASSWORD, 1).unwrap();
    assert_eq!(&file[..7], b"AES\x03\x00\x00\x00");
    assert!(parse_v3(&file).extensions.is_empty());
}

#[test]
fn files_with_extensions_read_back() {
    let plaintext = pattern(17);
    for (name, ext) in extension_sets() {
        let file = file_with_extensions(&ext, UTF8_PASSWORD, &plaintext);
        let layout = parse_v3(&file);
        assert_eq!(
            layout.extensions.len(),
            name.matches('+').count() + usize::from(name != "none"),
            "{name}"
        );
        let mut out = Vec::new();
        decrypt_verified(Cursor::new(&file), &mut out, UTF8_PASSWORD)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(out, plaintext, "{name}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Write tests: opt-in, against the official CLI
// ─────────────────────────────────────────────────────────────────────────────

/// The official CLI named by `AESCRYPT_BIN`.
///
/// # Panics
///
/// If `AESCRYPT_BIN` is unset or names no file: an ignored test that was asked
/// for must not pass without running.
fn official_bin() -> PathBuf {
    let path = std::env::var_os("AESCRYPT_BIN").map(PathBuf::from).expect(
        "set AESCRYPT_BIN to the official AES Crypt CLI, e.g. \
         C:\\Program Files\\AES Crypt\\aescrypt.exe",
    );
    assert!(
        path.is_file(),
        "AESCRYPT_BIN={} is not a file",
        path.display()
    );
    path
}

/// A fresh scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "aescrypt-rs-official-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the official CLI; returns whether it exited with 0.
fn official(bin: &Path, args: &[&std::ffi::OsStr]) -> bool {
    Command::new(bin)
        .arg("-q")
        .args(args)
        .status()
        .unwrap_or_else(|e| panic!("{}: {e}", bin.display()))
        .success()
}

fn official_decrypt(bin: &Path, password: &str, input: &Path, output: &Path) -> bool {
    official(
        bin,
        &[
            "-d".as_ref(),
            "-p".as_ref(),
            password.as_ref(),
            "-o".as_ref(),
            output.as_ref(),
            input.as_ref(),
        ],
    )
}

fn passwords() -> [&'static str; 2] {
    [ASCII_PASSWORD, UTF8_PASSWORD]
}

#[test]
#[ignore = "needs the official AES Crypt CLI: set AESCRYPT_BIN and pass --ignored"]
fn official_cli_decrypts_our_files() {
    let bin = official_bin();
    let dir = Scratch::new("ours-to-official");
    for password in passwords() {
        for &len in SIZES {
            let plaintext = pattern(len);
            let mut file = Vec::new();
            encrypt(
                Cursor::new(&plaintext),
                &mut file,
                password,
                WRITE_ITERATIONS,
            )
            .unwrap();
            let input = dir.path(&format!("{len}-{}.aes", password.len()));
            let output = dir.path(&format!("{len}-{}.out", password.len()));
            std::fs::write(&input, &file).unwrap();
            assert!(
                official_decrypt(&bin, password, &input, &output),
                "official CLI failed on our {len}-byte file, password {password:?}"
            );
            assert!(
                std::fs::read(&output).unwrap() == plaintext,
                "official CLI plaintext differs: {len} bytes, password {password:?}"
            );
        }
    }
}

#[test]
#[ignore = "needs the official AES Crypt CLI: set AESCRYPT_BIN and pass --ignored"]
fn official_cli_decrypts_our_file_at_our_default_iterations() {
    let bin = official_bin();
    let dir = Scratch::new("ours-default-iterations");
    let plaintext = pattern(17);
    let mut file = Vec::new();
    encrypt(
        Cursor::new(&plaintext),
        &mut file,
        UTF8_PASSWORD,
        DEFAULT_PBKDF2_ITERATIONS,
    )
    .unwrap();
    let (input, output) = (dir.path("in.aes"), dir.path("out"));
    std::fs::write(&input, &file).unwrap();
    assert!(official_decrypt(&bin, UTF8_PASSWORD, &input, &output));
    assert_eq!(std::fs::read(&output).unwrap(), plaintext);
}

#[test]
#[ignore = "needs the official AES Crypt CLI: set AESCRYPT_BIN and pass --ignored"]
fn official_cli_rejects_a_wrong_password_on_our_file() {
    let bin = official_bin();
    let dir = Scratch::new("ours-wrong-password");
    let mut file = Vec::new();
    encrypt(
        Cursor::new(pattern(17)),
        &mut file,
        ASCII_PASSWORD,
        WRITE_ITERATIONS,
    )
    .unwrap();
    let (input, output) = (dir.path("in.aes"), dir.path("out"));
    std::fs::write(&input, &file).unwrap();
    assert!(!official_decrypt(&bin, "wrong password", &input, &output));
}

#[test]
#[ignore = "needs the official AES Crypt CLI: set AESCRYPT_BIN and pass --ignored"]
fn official_cli_decrypts_our_files_with_extensions() {
    let bin = official_bin();
    let dir = Scratch::new("ours-extensions");
    let plaintext = pattern(17);
    for (i, (name, ext)) in extension_sets().into_iter().enumerate() {
        let file = file_with_extensions(&ext, UTF8_PASSWORD, &plaintext);
        let input = dir.path(&format!("{i}.aes"));
        let output = dir.path(&format!("{i}.out"));
        std::fs::write(&input, &file).unwrap();
        assert!(
            official_decrypt(&bin, UTF8_PASSWORD, &input, &output),
            "official CLI failed on extensions {name}"
        );
        assert_eq!(std::fs::read(&output).unwrap(), plaintext, "{name}");
    }
}

#[test]
#[ignore = "needs the official AES Crypt CLI: set AESCRYPT_BIN and pass --ignored"]
fn we_decrypt_fresh_official_files() {
    let bin = official_bin();
    let dir = Scratch::new("official-to-ours");
    for password in passwords() {
        for &len in SIZES {
            let plaintext = pattern(len);
            let input = dir.path(&format!("{len}-{}.plain", password.len()));
            let output = dir.path(&format!("{len}-{}.aes", password.len()));
            std::fs::write(&input, &plaintext).unwrap();
            let iterations = WRITE_ITERATIONS.to_string();
            assert!(
                official(
                    &bin,
                    &[
                        "-e".as_ref(),
                        "-p".as_ref(),
                        password.as_ref(),
                        "-i".as_ref(),
                        iterations.as_ref(),
                        "-o".as_ref(),
                        output.as_ref(),
                        input.as_ref(),
                    ],
                ),
                "official CLI failed to encrypt {len} bytes"
            );
            let file = std::fs::read(&output).unwrap();
            let layout = parse_v3(&file);
            assert_eq!(layout.extensions.len(), 1);
            assert_eq!(layout.extensions[0].0, b"CREATED_BY");
            assert_eq!(iterations_in(&file, &layout), WRITE_ITERATIONS);
            let mut out = Vec::new();
            decrypt_verified(Cursor::new(&file), &mut out, password)
                .unwrap_or_else(|e| panic!("{len} bytes, password {password:?}: {e}"));
            assert!(
                out == plaintext,
                "{len} bytes, password {password:?}: plaintext differs"
            );
        }
    }
}
