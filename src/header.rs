//! AES Crypt file-header parsing.
//!
//! This module exposes [`read_version`], a fast, allocation-free reader for the
//! 3- to 5-byte fixed prefix shared by every AES Crypt file format version (v0–v3).
//! It is the cheapest way to triage a file before deciding whether to invoke
//! [`crate::decrypt()`].
//!
//! For the full header layout — including iteration count, public IV, extensions,
//! encrypted session block, and HMAC — see [`crate::decryption::read_file_version`]
//! (the strict version-prefix parser used by [`crate::decrypt()`]) and the
//! per-stage table in [`crate::decryption`].

use crate::error::AescryptError;
use std::io::Read;

/// Reads the AES Crypt format version from the head of `reader` without decrypting.
///
/// `read_version` consumes the minimum number of bytes needed to identify the
/// format version (3 to 5 bytes depending on the version) and returns the
/// version number `0..=3`. It is the canonical entry point for batch tools that
/// need to triage `.aes` files before committing to a full
/// [`crate::decrypt()`] call.
///
/// # Format
///
/// All AES Crypt files start with the ASCII bytes `"AES"`. The bytes that follow
/// disambiguate the version:
///
/// | Bytes after `"AES"` | Detected version | Notes                                   |
/// | ------------------- | :--------------: | --------------------------------------- |
/// | none (EOF)          | `0`              | Classic 3-byte v0 stub.                 |
/// | `\x00` (1 byte)     | `0`              | 4-byte v0 stub.                         |
/// | `\x00 \x00`         | `0`              | 5-byte v0 with zero modulo.             |
/// | `\x00 X` (X any)    | `0`              | 5-byte v0; the modulo byte is ignored.  |
/// | `\x01 \x00`         | `1`              | v1; reserved byte must be `0x00`.       |
/// | `\x02 \x00`         | `2`              | v2; reserved byte must be `0x00`.       |
/// | `\x03 \x00`         | `3`              | v3; reserved byte must be `0x00`.       |
///
/// # Compatibility
///
/// This function only parses the version prefix. It does not validate extension
/// blocks, the iteration count, the public IV, the encrypted session block, or
/// the payload HMAC — all of which live further into the file and are validated
/// by [`crate::decrypt()`].
///
/// # Errors
///
/// - [`AescryptError::Io`] — the reader returned an error (other than
///   [`std::io::ErrorKind::Interrupted`], which is retried) while reading any of
///   the first five bytes, or reported reading more bytes than it was asked for
///   ([`std::io::ErrorKind::InvalidData`]); or the input ends before the three
///   magic bytes, or after a v1–v3 version byte and before its reserved byte
///   ([`std::io::ErrorKind::UnexpectedEof`]). EOF right after `"AES"`, or after
///   a `0x00` fourth byte, is **not** an error: it marks a 3- or 4-byte v0
///   header.
/// - [`AescryptError::NotAescrypt`] — the magic is not `b"AES"`.
/// - [`AescryptError::UnsupportedVersion`] — the version byte exceeds `3`,
///   whether or not a fifth byte follows.
/// - [`AescryptError::MalformedHeader`] — the reserved byte after a v1/v2/v3
///   version is not `0x00`.
///
/// # Panics
///
/// Never panics on valid or malformed input. A reader that returns its bytes in
/// pieces (a pipe, a socket) is read until the two bytes after `"AES"` arrive or
/// it reports EOF, so the result does not depend on how it splits them.
///
/// # Security
///
/// `read_version` is deliberately permissive about the trailing v0 modulo byte
/// (it accepts any value) because legacy AES Crypt files in the wild are not
/// always padded with `0x00`. The reserved-byte check for v1–v3 is **strict**
/// (must be `0x00`) to reject crafted headers that hide payload behind an
/// otherwise-valid magic. No keys, IVs, or plaintext are touched.
///
/// # Thread Safety
///
/// `read_version` borrows the reader; it is `Send + Sync` whenever the reader is.
/// The function holds no shared state and is safe to call concurrently on
/// independent readers.
///
/// # Examples
///
/// ```
/// use aescrypt_rs::read_version;
/// use std::io::Cursor;
///
/// // v3 file header
/// let header = b"AES\x03\x00";
/// let version = read_version(Cursor::new(header))?;
/// assert_eq!(version, 3);
///
/// // v0 file header (3-byte)
/// let header = b"AES";
/// let version = read_version(Cursor::new(header))?;
/// assert_eq!(version, 0);
/// # Ok::<(), aescrypt_rs::AescryptError>(())
/// ```
///
/// # See also
///
/// - [`crate::decrypt()`] — full decryption pipeline.
/// - [`crate::decryption::read_file_version`] — internal version reader used by
///   [`crate::decrypt()`]; stricter than `read_version` (always reads 5 bytes).
pub fn read_version<R: Read>(mut reader: R) -> Result<u8, AescryptError> {
    let mut magic = [0u8; 3];
    if read_up_to(&mut reader, &mut magic)? < magic.len() {
        return Err(AescryptError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "input ends before the 3-byte \"AES\" magic",
        )));
    }

    if magic != [b'A', b'E', b'S'] {
        return Err(AescryptError::NotAescrypt);
    }

    let mut buf = [0u8; 2];
    match read_up_to(&mut reader, &mut buf)? {
        2 => {
            let version = buf[0];
            let reserved = buf[1];

            if version > 3 {
                return Err(AescryptError::UnsupportedVersion(version));
            }
            if version >= 1 && reserved != 0x00 {
                return Err(AescryptError::MalformedHeader(
                    "invalid header: reserved byte must be 0x00 for v1–v3",
                ));
            }
            Ok(version)
        }
        1 => match buf[0] {
            // Only `0x00` after "AES" → legacy v0 4-byte header
            0 => Ok(0),
            // Same answer as with the reserved byte present
            v if v > 3 => Err(AescryptError::UnsupportedVersion(v)),
            // A v1–v3 version byte with the reserved byte missing: truncated
            _ => Err(AescryptError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "input ends before the reserved byte of a v1-v3 header",
            ))),
        },
        _ => {
            // EOF after "AES" → classic 3-byte v0 header
            Ok(0)
        }
    }
}

/// Fills `buf` from `reader` until it is full or the reader reports EOF, and
/// returns how many bytes it holds.
///
/// Unlike a single [`Read::read`], the count does not depend on how the reader
/// splits its data. Unlike [`Read::read_exact`], EOF before `buf` is full is not
/// an error, because a short v0 header ends there.
///
/// # Errors
///
/// The reader's first error other than [`std::io::ErrorKind::Interrupted`],
/// which is retried, or [`std::io::ErrorKind::InvalidData`] if the reader
/// reports reading more bytes than `buf` had room for.
fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, AescryptError> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..) {
        if rest.is_empty() {
            break;
        }
        let room = rest.len();
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) if n <= room => filled += n,
            Ok(_) => {
                return Err(AescryptError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "reader reported more bytes than the buffer holds",
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(AescryptError::Io(e)),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn real_world_vectors() {
        let cases = &[
            ("41455300", 0u8),   // v0: 4-byte
            ("4145530000", 0u8), // v0: 5-byte clean
            ("41455300ff", 0u8), // v0: 5-byte garbage
            ("4145530100", 1u8),
            ("4145530200", 2u8),
            ("4145530300", 3u8),
        ];

        for &(hex, expected) in cases {
            let bytes = hex::decode(hex).unwrap();
            assert_eq!(read_version(Cursor::new(&bytes)).unwrap(), expected);
        }
    }

    #[test]
    fn short_file_only_aes() {
        assert_eq!(read_version(Cursor::new(b"AES")).unwrap(), 0);
    }

    /// Hands out one byte per `read`, as a pipe or socket may.
    struct OneByteAtATime<'a>(&'a [u8]);

    impl Read for OneByteAtATime<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match (self.0.split_first(), buf.first_mut()) {
                (Some((&byte, rest)), Some(slot)) => {
                    *slot = byte;
                    self.0 = rest;
                    Ok(1)
                }
                _ => Ok(0),
            }
        }
    }

    #[test]
    fn split_reads_give_the_same_version() {
        let cases: &[(&[u8], u8)] = &[
            (b"AES", 0),
            (b"AES\x00", 0),
            (b"AES\x00\x07", 0),
            (b"AES\x01\x00", 1),
            (b"AES\x02\x00", 2),
            (b"AES\x03\x00", 3),
        ];
        for &(bytes, expected) in cases {
            assert_eq!(
                read_version(OneByteAtATime(bytes)).unwrap(),
                expected,
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn split_reads_keep_header_errors() {
        let err = read_version(OneByteAtATime(b"AES\x03\x01")).unwrap_err();
        assert!(matches!(err, AescryptError::MalformedHeader(_)), "{err:?}");
        let err = read_version(OneByteAtATime(b"AES\x04\x00")).unwrap_err();
        assert!(
            matches!(err, AescryptError::UnsupportedVersion(4)),
            "{err:?}"
        );
        // Four bytes: a version above 3 is unsupported, not a bad v0 header,
        // and a v1-v3 version byte without its reserved byte is truncated.
        let err = read_version(OneByteAtATime(b"AES\x04")).unwrap_err();
        assert!(
            matches!(err, AescryptError::UnsupportedVersion(4)),
            "{err:?}"
        );
        let err = read_version(OneByteAtATime(b"AES\x03")).unwrap_err();
        assert!(
            matches!(&err, AescryptError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
            "{err:?}"
        );
    }

    /// Returns `"AES"`, then fails with `kind` once, then (if asked again)
    /// serves `after`.
    struct FailsAfterMagic {
        step: u8,
        kind: std::io::ErrorKind,
        after: &'static [u8],
    }

    impl Read for FailsAfterMagic {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.step += 1;
            let src: &[u8] = match self.step {
                1 => b"AES",
                2 => return Err(std::io::Error::new(self.kind, "test")),
                3 => self.after,
                _ => b"",
            };
            let n = src.len().min(buf.len());
            buf[..n].copy_from_slice(&src[..n]);
            Ok(n)
        }
    }

    #[test]
    fn io_error_after_magic_is_an_error_not_v0() {
        let reader = FailsAfterMagic {
            step: 0,
            kind: std::io::ErrorKind::BrokenPipe,
            after: b"\x03\x00",
        };
        let err = read_version(reader).unwrap_err();
        assert!(
            matches!(&err, AescryptError::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe),
            "{err:?}"
        );
    }

    #[test]
    fn interrupted_read_is_retried() {
        let reader = FailsAfterMagic {
            step: 0,
            kind: std::io::ErrorKind::Interrupted,
            after: b"\x03\x00",
        };
        assert_eq!(read_version(reader).unwrap(), 3);
    }

    /// Claims to have read one byte more than it was given room for.
    struct OverReports;

    impl Read for OverReports {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(buf.len() + 1)
        }
    }

    #[test]
    fn over_reporting_reader_is_an_error_not_a_panic() {
        let err = read_version(OverReports).unwrap_err();
        assert!(
            matches!(&err, AescryptError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData),
            "{err:?}"
        );
    }

    #[test]
    fn input_shorter_than_magic_is_unexpected_eof() {
        let err = read_version(Cursor::new(b"AE")).unwrap_err();
        assert!(
            matches!(&err, AescryptError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
            "{err:?}"
        );
    }

    #[test]
    fn invalid_magic() {
        let err = read_version(Cursor::new(b"XYZ\x03\x00")).unwrap_err();
        assert!(matches!(err, AescryptError::NotAescrypt), "{err:?}");
    }
}
