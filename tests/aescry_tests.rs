//! `tests/aescry_tests.rs`
//! Interoperability with fixtures from an independent implementation: the
//! [aescry](https://github.com/danielpclark/aescry) crate (MIT OR Apache-2.0),
//! vendored in `tests/test_data/aescry/` (see the README there).
//!
//! What these add over the crate's own vectors, which all use the ASCII
//! password `"Hello"`:
//!
//! - Non-ASCII passwords (`✓`), which v0–v2 encode as UTF-16LE and v3 as UTF-8.
//! - Files and streams written by Python code that shares nothing with this
//!   crate, each of which the official AES Crypt 4.7 tool also decrypts.
//! - v2 and v3 headers carrying extensions (`CREATED_BY` and, in the `.aes`
//!   files, an empty 128-byte container).
//! - Known-answer streams for v3 that this crate's write path must reproduce
//!   byte for byte from the same fixed IVs and session key.

// Test crate: helpers and fixtures are explained by the tests that use them.
#![allow(clippy::missing_docs_in_private_items)]

use aescrypt_rs::aliases::{Aes256Key32, Iv16};
use aescrypt_rs::{AescryptError, decrypt, decrypt_verified, read_version, verify};
use std::io::Cursor;
use std::path::PathBuf;

mod common;
use common::encrypt_with_fixed_session_and_extensions;

/// The password of every `fox.*.aes` and `empty.*.aes` file.
const FILE_PASSWORD: &str = "aescry test ✓";

/// The password of every stream in `kat.txt`, before per-version encoding.
const KAT_PASSWORD: &str = "kat password ✓";

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/test_data/aescry")
}

fn read_fixture(name: &str) -> Vec<u8> {
    let path = data_dir().join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Every `.aes` fixture, with its version and expected plaintext.
fn files() -> Vec<(String, u8, Vec<u8>)> {
    let fox = read_fixture("fox.txt");
    let mut out = Vec::new();
    for (stem, plaintext) in [("fox", fox), ("empty", Vec::new())] {
        for version in 0..=3u8 {
            out.push((format!("{stem}.v{version}.aes"), version, plaintext.clone()));
        }
    }
    out
}

/// One known-answer stream from `kat.txt`.
struct Kat {
    version: u8,
    password: Vec<u8>,
    iterations: u32,
    public_iv: [u8; 16],
    session_iv: [u8; 16],
    session_key: [u8; 32],
    extension: Vec<u8>,
    plaintext: Vec<u8>,
    stream: Vec<u8>,
}

fn hex(field: &str, value: &str) -> Vec<u8> {
    hex::decode(value).unwrap_or_else(|e| panic!("kat.txt {field}: {e}"))
}

fn fixed<const N: usize>(field: &str, value: &str) -> [u8; N] {
    hex(field, value)
        .try_into()
        .unwrap_or_else(|_| panic!("kat.txt {field}: expected {N} bytes"))
}

/// Parses `kat.txt`: `key = hex` lines, one blank-line-separated record per
/// stream, `#` comments.
fn kats() -> Vec<Kat> {
    let text = String::from_utf8(read_fixture("kat.txt")).expect("kat.txt is UTF-8");
    let mut out = Vec::new();
    for record in text.split("\n\n") {
        let fields: Vec<(&str, &str)> = record
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let (k, v) = l.split_once('=').expect("kat.txt line has '='");
                (k.trim(), v.trim())
            })
            .collect();
        if fields.is_empty() {
            continue;
        }
        let get = |key: &str| {
            fields
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .unwrap_or_else(|| panic!("kat.txt record without {key}"))
        };
        out.push(Kat {
            version: u8::from_str_radix(get("version"), 16).expect("kat.txt version"),
            password: hex("password", get("password")),
            iterations: u32::from_str_radix(get("iterations"), 16).expect("kat.txt iterations"),
            public_iv: fixed("public_iv", get("public_iv")),
            session_iv: fixed("session_iv", get("session_iv")),
            session_key: fixed("session_key", get("session_key")),
            extension: hex("extension", get("extension")),
            plaintext: hex("plaintext", get("plaintext")),
            stream: hex("stream", get("stream")),
        });
    }
    out
}

/// The password octets each version's key derivation sees.
fn encoded_password(version: u8, password: &str) -> Vec<u8> {
    if version == 3 {
        password.as_bytes().to_vec()
    } else {
        password.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
}

#[test]
fn kat_file_has_three_streams_per_version() {
    let kats = kats();
    assert_eq!(kats.len(), 12);
    for version in 0..=3u8 {
        assert_eq!(kats.iter().filter(|k| k.version == version).count(), 3);
    }
}

#[test]
fn kat_passwords_are_the_documented_text() {
    for kat in kats() {
        assert_eq!(
            kat.password,
            encoded_password(kat.version, KAT_PASSWORD),
            "v{}",
            kat.version
        );
    }
}

#[test]
fn files_decrypt() {
    for (name, _, plaintext) in files() {
        let mut out = Vec::new();
        decrypt(Cursor::new(read_fixture(&name)), &mut out, FILE_PASSWORD)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(out, plaintext, "{name}");
    }
}

#[test]
fn files_decrypt_verified_and_verify() {
    for (name, version, plaintext) in files() {
        let data = read_fixture(&name);

        let mut out = Vec::new();
        let outcome = decrypt_verified(Cursor::new(&data), &mut out, FILE_PASSWORD)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(out, plaintext, "{name}");
        assert_eq!(outcome.version, version, "{name}");
        assert_eq!(outcome.plaintext_len, plaintext.len() as u64, "{name}");

        let checked =
            verify(Cursor::new(&data), FILE_PASSWORD).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(checked, outcome, "{name}");
    }
}

#[test]
fn files_report_their_version() {
    for (name, version, _) in files() {
        let found = read_version(Cursor::new(read_fixture(&name)))
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(found, version, "{name}");
    }
}

/// The `✓` is what makes these files a test of password encoding: dropping it
/// must fail authentication, not decrypt.
#[test]
fn files_reject_the_password_without_its_non_ascii_character() {
    for (name, _, _) in files() {
        let err = verify(Cursor::new(read_fixture(&name)), "aescry test ")
            .expect_err(&format!("{name}: accepted the wrong password"));
        assert!(
            matches!(
                err,
                AescryptError::SessionAuthFailed | AescryptError::PayloadAuthFailed
            ),
            "{name}: {err:?}"
        );
    }
}

#[test]
fn kat_streams_decrypt() {
    for (i, kat) in kats().into_iter().enumerate() {
        let mut out = Vec::new();
        decrypt(Cursor::new(&kat.stream), &mut out, KAT_PASSWORD)
            .unwrap_or_else(|e| panic!("kat #{i} (v{}): {e:?}", kat.version));
        assert_eq!(out, kat.plaintext, "kat #{i} (v{})", kat.version);

        let outcome = verify(Cursor::new(&kat.stream), KAT_PASSWORD)
            .unwrap_or_else(|e| panic!("kat #{i} (v{}): {e:?}", kat.version));
        assert_eq!(outcome.version, kat.version, "kat #{i}");
        assert_eq!(
            outcome.plaintext_len,
            kat.plaintext.len() as u64,
            "kat #{i}"
        );
    }
}

/// This crate writes only v3, so only the v3 streams can be reproduced.
#[test]
fn kat_v3_streams_are_reproduced_byte_for_byte() {
    let v3: Vec<Kat> = kats().into_iter().filter(|k| k.version == 3).collect();
    assert_eq!(v3.len(), 3);
    for (i, kat) in v3.into_iter().enumerate() {
        let ext_len = u16::try_from(kat.extension.len()).expect("extension fits a u16");
        let mut extensions = ext_len.to_be_bytes().to_vec();
        extensions.extend_from_slice(&kat.extension);

        let mut written = Vec::new();
        encrypt_with_fixed_session_and_extensions(
            Cursor::new(&kat.plaintext),
            &mut written,
            KAT_PASSWORD,
            kat.iterations,
            &Iv16::new(kat.public_iv),
            &Iv16::new(kat.session_iv),
            &Aes256Key32::new(kat.session_key),
            &extensions,
        )
        .unwrap_or_else(|e| panic!("v3 kat #{i}: {e:?}"));
        assert_eq!(
            hex::encode(&written),
            hex::encode(&kat.stream),
            "v3 kat #{i}"
        );
    }
}
