//! `tests/interrupted_reader_tests.rs`
//! A reader that returns `ErrorKind::Interrupted` is retried, not treated as a
//! failure, by every entry point: in the header, in the payload, and on the
//! encrypt side. Signals interrupt reads from pipes and stdin, which `verify`
//! and the streaming API are documented to accept.

// Test crate: helpers and fixtures are explained by the tests that use them.
#![allow(clippy::missing_docs_in_private_items)]

use aescrypt_rs::{decrypt, decrypt_verified, encrypt, read_version, verify};
use std::io::{self, Cursor, Read, Seek, SeekFrom};

const PASSWORD: &str = "pw";
const PLAINTEXT_LEN: usize = 200_000;

fn plaintext() -> Vec<u8> {
    (0..PLAINTEXT_LEN).map(|i| (i % 251) as u8).collect()
}

fn ciphertext() -> Vec<u8> {
    let mut out = Vec::new();
    encrypt(Cursor::new(plaintext()), &mut out, PASSWORD, 1).unwrap();
    out
}

/// Serves `data`, but fails with `Interrupted` once at each offset in `at`,
/// the first time a read reaches it. Seeking is passed through, and does not
/// re-arm an interruption already delivered.
struct Interrupting {
    inner: Cursor<Vec<u8>>,
    at: Vec<u64>,
    delivered: usize,
}

impl Interrupting {
    fn new(data: Vec<u8>, at: &[u64]) -> Self {
        Self {
            inner: Cursor::new(data),
            at: at.to_vec(),
            delivered: 0,
        }
    }
}

impl Read for Interrupting {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let pos = self.inner.position();
        if let Some(&next) = self.at.get(self.delivered) {
            if pos >= next {
                self.delivered += 1;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "signal"));
            }
            // Stop short of the next interruption so it lands exactly there.
            let room = usize::try_from(next - pos).unwrap_or(usize::MAX);
            let n = buf.len().min(room);
            return self.inner.read(&mut buf[..n]);
        }
        self.inner.read(buf)
    }
}

impl Seek for Interrupting {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

/// One interruption inside the header, one mid-payload (the reviewer's repro:
/// byte 100,000 of a 200,000-byte plaintext), one in the trailer.
fn offsets(file_len: usize) -> Vec<u64> {
    vec![2, 100_000, file_len as u64 - 10]
}

#[test]
fn verify_retries_interrupted_reads() {
    let file = ciphertext();
    let at = offsets(file.len());
    let outcome = verify(Interrupting::new(file, &at), PASSWORD).unwrap();
    assert_eq!(outcome.version, 3);
    assert_eq!(outcome.plaintext_len, PLAINTEXT_LEN as u64);
}

#[test]
fn decrypt_retries_interrupted_reads() {
    let file = ciphertext();
    let at = offsets(file.len());
    let mut out = Vec::new();
    decrypt(Interrupting::new(file, &at), &mut out, PASSWORD).unwrap();
    assert_eq!(out, plaintext());
}

#[test]
fn decrypt_verified_retries_interrupted_reads() {
    let file = ciphertext();
    let at = offsets(file.len());
    let mut out = Vec::new();
    let outcome = decrypt_verified(Interrupting::new(file, &at), &mut out, PASSWORD).unwrap();
    assert_eq!(outcome.plaintext_len, PLAINTEXT_LEN as u64);
    assert_eq!(out, plaintext());
}

#[test]
fn read_version_retries_interrupted_reads() {
    for at in 0..5u64 {
        let reader = Interrupting::new(b"AES\x03\x00".to_vec(), &[at]);
        assert_eq!(read_version(reader).unwrap(), 3, "interrupted at {at}");
    }
}

#[test]
fn encrypt_retries_interrupted_reads() {
    let mut file = Vec::new();
    let source = Interrupting::new(plaintext(), &[0, 100_000, PLAINTEXT_LEN as u64 - 1]);
    encrypt(source, &mut file, PASSWORD, 1).unwrap();
    let mut out = Vec::new();
    decrypt(Cursor::new(file), &mut out, PASSWORD).unwrap();
    assert_eq!(out, plaintext());
}
