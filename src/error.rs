//! Error types for AES Crypt operations.
//!
//! Every fallible function in this crate returns
//! [`Result<T, AescryptError>`](AescryptError). Each variant names one kind of
//! failure, so callers branch on the variant and never on message text.
//!
//! # Variants at a glance
//!
//! | Variant | Raised when | Official engine result |
//! | --- | --- | --- |
//! | [`Io`](AescryptError::Io) | the reader or writer fails, or input ends early | `IOError` |
//! | [`NotAescrypt`](AescryptError::NotAescrypt) | the input does not start with `AES` | `InvalidAESCryptStream` |
//! | [`UnsupportedVersion`](AescryptError::UnsupportedVersion) | the version byte is above 3, or a write helper is asked for a version below 3 | `UnsupportedAESCryptVersion` |
//! | [`MalformedHeader`](AescryptError::MalformedHeader) | a header field is invalid (reserved byte, v0 version byte, too many extensions) | `InvalidAESCryptStream` |
//! | [`IterationsOutOfRange`](AescryptError::IterationsOutOfRange) | a PBKDF2 iteration count is outside [`PBKDF2_MIN_ITER`]`..=`[`PBKDF2_MAX_ITER`] | `InvalidIterations` |
//! | [`EmptyPassword`](AescryptError::EmptyPassword) | [`encrypt`] is given an empty password | `InvalidPassword` |
//! | [`SessionAuthFailed`](AescryptError::SessionAuthFailed) | the session-block HMAC (v1–v3) does not match | `AlteredMessage` |
//! | [`PayloadAuthFailed`](AescryptError::PayloadAuthFailed) | the payload HMAC does not match | `AlteredMessage` |
//! | [`MalformedTrailer`](AescryptError::MalformedTrailer) | the input ends with the wrong number of trailer bytes, or a v3 file has no final block | `InvalidAESCryptStream` |
//! | [`InvalidPadding`](AescryptError::InvalidPadding) | the v3 PKCS#7 padding is invalid, after the HMAC has verified | `InvalidAESCryptStream` |
//! | [`InputChanged`](AescryptError::InputChanged) | the input of [`decrypt_verified`] changed between its two passes | — |
//! | [`KdfFailed`](AescryptError::KdfFailed) | the PBKDF2 implementation rejects its parameters | `InternalError` |
//!
//! The last column names the closest result in the official AES Crypt engine,
//! for code ported from it. The official engine reports both HMAC failures as
//! one result; this crate keeps them apart, because for v1–v3 they mean
//! different things (see each variant).
//!
//! # Messages
//!
//! The [`Display`](std::fmt::Display) text is for people. It may be reworded
//! in a patch release, and the `&'static str` detail carried by
//! [`MalformedHeader`](AescryptError::MalformedHeader) and
//! [`MalformedTrailer`](AescryptError::MalformedTrailer) is part of that text,
//! not a stable code. Messages never contain the password, keys, IVs, salts
//! or plaintext, so they are safe to log.
//!
//! [`encrypt`]: crate::encrypt()
//! [`decrypt_verified`]: crate::decrypt_verified()
//! [`PBKDF2_MIN_ITER`]: crate::constants::PBKDF2_MIN_ITER
//! [`PBKDF2_MAX_ITER`]: crate::constants::PBKDF2_MAX_ITER

use crate::constants::{PBKDF2_MAX_ITER, PBKDF2_MIN_ITER};

use thiserror::Error;

/// The error type returned by every fallible AES Crypt operation in this crate.
///
/// Non-exhaustive: later releases may add variants without a breaking change,
/// so a `match` needs a wildcard arm. See the [module docs](self) for a table
/// of every variant.
///
/// # Discarding output
///
/// [`crate::decrypt()`] writes plaintext before it checks the payload HMAC.
/// When it returns any error, discard what it wrote.
/// [`crate::decrypt_verified()`] and [`crate::verify()`] write nothing on an
/// authentication failure.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum AescryptError {
    /// An I/O operation on the underlying reader or writer failed.
    ///
    /// Wraps [`std::io::Error`] unchanged. Besides file and pipe errors, input
    /// that ends inside the header or the session block surfaces here as
    /// [`std::io::ErrorKind::UnexpectedEof`].
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The input does not start with the `AES` magic bytes, so it is not an
    /// AES Crypt file.
    ///
    /// Returned by [`crate::read_version`],
    /// [`crate::decryption::read_file_version`] and every decrypt function.
    #[error("not an AES Crypt file (invalid magic header)")]
    NotAescrypt,

    /// The file declares an AES Crypt format version this crate cannot read,
    /// or a write helper was asked for a version it does not write.
    ///
    /// Returned when the version byte is above 3 ([`crate::read_version`],
    /// [`crate::decryption::read_file_version`], every decrypt function), and
    /// by [`crate::encryption::write_header`],
    /// [`write_extensions`](crate::encryption::write_extensions) and
    /// [`write_iterations`](crate::encryption::write_iterations) for a version
    /// below 3. The `u8` is the rejected version.
    #[error("Unsupported version: {0}")]
    UnsupportedVersion(u8),

    /// A header field is invalid: a non-zero reserved byte in a v1–v3 header,
    /// a non-zero version byte in a short v0 header, or more than 256
    /// extensions.
    ///
    /// The `&'static str` says which, for the message only.
    #[error("{0}")]
    MalformedHeader(&'static str),

    /// A PBKDF2 iteration count is outside
    /// [`PBKDF2_MIN_ITER`]`..=`[`PBKDF2_MAX_ITER`].
    ///
    /// Read from a v3 header by every decrypt function and
    /// [`crate::decryption::read_kdf_iterations`]; checked on input by
    /// [`crate::encrypt()`], [`crate::encryption::write_iterations`] and
    /// [`crate::encryption::derive_setup_key`]. `found` is the rejected count.
    #[error(
        "KDF iterations {found} outside the accepted range {min}..={max}",
        min = PBKDF2_MIN_ITER,
        max = PBKDF2_MAX_ITER
    )]
    IterationsOutOfRange {
        /// The iteration count that was rejected.
        found: u32,
    },

    /// [`crate::encrypt()`] was given an empty password.
    ///
    /// Decryption accepts an empty password; see [`crate::decrypt()`].
    #[error("empty password")]
    EmptyPassword,

    /// The session-block HMAC does not match (v1–v3 files).
    ///
    /// The session block is checked with a key derived from the password, so
    /// this almost always means a **wrong password**. It can also mean the
    /// header was damaged or tampered with; the two cannot be told apart. No
    /// payload has been read or written when this is returned.
    ///
    /// v0 files have no session block and never return this variant: for them
    /// a wrong password surfaces as [`PayloadAuthFailed`](Self::PayloadAuthFailed).
    #[error("session data corrupted or tampered (HMAC mismatch)")]
    SessionAuthFailed,

    /// The payload HMAC does not match.
    ///
    /// For v1–v3 files the password was already confirmed by the session
    /// block, so this means the encrypted data was **damaged or tampered
    /// with**. For v0 files, which have no session block, it can also mean a
    /// **wrong password**.
    #[error("HMAC verification failed")]
    PayloadAuthFailed,

    /// The input ends with the wrong number of trailer bytes for its version,
    /// or a v3 file has no final ciphertext block. Usually a truncated file.
    ///
    /// The `&'static str` says which, for the message only.
    #[error("{0}")]
    MalformedTrailer(&'static str),

    /// The PKCS#7 padding of a v3 file's final block is invalid.
    ///
    /// Reported only after the payload HMAC has verified, so it reveals
    /// nothing to an attacker (it is never a padding oracle): a file that
    /// fails both checks returns [`PayloadAuthFailed`](Self::PayloadAuthFailed).
    /// An authentic file with bad padding comes from a faulty encrypter.
    #[error("v3: invalid PKCS#7 padding")]
    InvalidPadding,

    /// The input of [`crate::decrypt_verified()`] changed between its
    /// verification pass and its decryption pass.
    ///
    /// Plaintext may already have been written; discard it.
    #[error("input changed between verification and decryption")]
    InputChanged,

    /// The PBKDF2 implementation rejected its parameters.
    ///
    /// Not reachable with the parameters this crate uses (a 32-byte key and
    /// an iteration count already range-checked); kept so a future dependency
    /// change cannot turn into a panic.
    #[error("PBKDF2 key derivation failed")]
    KdfFailed,
}
