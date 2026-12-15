//! Low-level utility functions used by the encryption and decryption pipelines.
//!
//! Most callers will not need anything from this module directly;
//! [`xor_blocks`] is exposed because it is useful when composing custom CBC
//! pipelines. The password re-encoding for v0–v2 (`utf8_to_utf16le`) is
//! internal since 0.3.0; [`crate::derive_ackdf_key`] does it for callers.

/// Re-encodes a password as a UTF-16-LE byte vector.
///
/// AES Crypt v0–v2 ACKDF hashes passwords as little-endian UTF-16 code units;
/// this helper performs the conversion inside [`crate::derive_ackdf_key`].
///
/// Crate-private since 0.3.0. It returns the password's UTF-16-LE copy as a
/// plain `Vec<u8>`, and a copy handed to outside code is beyond this crate's
/// reach to wipe; keeping the function internal means every copy is wrapped
/// by its one caller.
///
/// The output `Vec<u8>` length is always twice the number of UTF-16 code units
/// produced from `input` — i.e. **bytes**, not code units. A character outside
/// the Basic Multilingual Plane becomes a surrogate pair (four bytes).
///
/// Takes `&str`, so the input is valid UTF-8 by construction and the
/// conversion cannot fail.
///
/// # Panics
///
/// Never panics.
///
/// # Security
///
/// Returns a plain `Vec<u8>` (not a [`secure-gate`] alias), allocated at its
/// exact final size so it never reallocates and leaves no partial copies.
/// [`crate::derive_ackdf_key`], the only caller, moves it straight into a
/// `Dynamic<Vec<u8>>`, which zeroizes it on drop.
///
/// [`secure-gate`]: https://github.com/Slurp9187/secure-gate
#[inline(always)]
pub(crate) fn utf8_to_utf16le(input: &str) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.encode_utf16().count() * 2);
    for code_unit in input.encode_utf16() {
        output.extend_from_slice(&code_unit.to_le_bytes());
    }
    output
}

/// XORs the first 16 bytes of `block_a` and `block_b` into the first 16 bytes
/// of `output`.
///
/// Used by both encryption and decryption paths for AES-CBC chaining. The
/// fixed length of 16 makes this function easy to inline as a tight loop on
/// every supported target.
///
/// # Errors
///
/// Infallible.
///
/// # Panics
///
/// Panics if any of `block_a`, `block_b`, or `output` is shorter than 16
/// bytes (Rust's normal slice-bounds panic; this is **not** undefined
/// behavior).
///
/// # Examples
///
/// ```
/// use aescrypt_rs::utilities::xor_blocks;
///
/// let block_a = [0xFF; 16];
/// let block_b = [0xAA; 16];
/// let mut output = [0u8; 16];
///
/// xor_blocks(&block_a, &block_b, &mut output);
/// assert_eq!(output, [0x55; 16]); // 0xFF ^ 0xAA = 0x55
/// ```
#[inline(always)]
pub const fn xor_blocks(block_a: &[u8], block_b: &[u8], output: &mut [u8]) {
    let mut i = 0;
    while i < 16 {
        output[i] = block_a[i] ^ block_b[i];
        i += 1;
    }
}

/// Reads until `buf` is full or the reader reports end of input, and returns
/// how many bytes were read. Unlike `read_exact`, a short final read is not an
/// error: streaming decryption needs to know exactly where the input ended.
///
/// # Errors
///
/// The first error `reader` returns other than `ErrorKind::Interrupted`, which
/// is retried, unchanged; bytes read before it are kept in `buf` but not
/// counted.
#[inline(always)]
pub(crate) fn read_until_full<R: std::io::Read>(
    reader: &mut R,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(k) => total += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_to_utf16le_ascii() {
        let input = "hello";
        let result = utf8_to_utf16le(input);

        // "hello" in UTF-16LE: h(0x68,0x00) e(0x65,0x00) l(0x6C,0x00) l(0x6C,0x00) o(0x6F,0x00)
        let expected = vec![0x68, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x6F, 0x00];
        assert_eq!(result, expected);
    }

    #[test]
    fn utf8_to_utf16le_empty() {
        let input = "";
        let result = utf8_to_utf16le(input);
        assert_eq!(result, Vec::<u8>::new());
    }

    #[test]
    fn utf8_to_utf16le_unicode() {
        let input = "パスワード";
        let result = utf8_to_utf16le(input);

        // Should be valid UTF-16LE encoding
        assert!(!result.is_empty());
        assert_eq!(result.len() % 2, 0, "UTF-16LE should have even length");

        // Verify we can decode it back
        let utf16: Vec<u16> = result
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        let decoded = String::from_utf16(&utf16).unwrap();
        assert_eq!(decoded, "パスワード");
    }

    #[test]
    fn utf8_to_utf16le_emoji() {
        let input = "🔐💻";
        let result = utf8_to_utf16le(input);

        // Emojis are surrogate pairs in UTF-16
        assert!(!result.is_empty());
        assert_eq!(result.len() % 2, 0);

        // Verify we can decode it back
        let utf16: Vec<u16> = result
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        let decoded = String::from_utf16(&utf16).unwrap();
        assert_eq!(decoded, "🔐💻");
    }

    /// Byte-exact against the standard library's UTF-16 encoder, including a
    /// character outside the Basic Multilingual Plane (a surrogate pair) and a
    /// decomposed accent, which must pass through unnormalized.
    #[test]
    fn utf8_to_utf16le_matches_std_encoder() {
        for input in ["pässwörd €🔑", "a\u{0308}", "\u{1F511}"] {
            let expected: Vec<u8> = input.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert_eq!(utf8_to_utf16le(input), expected, "{input:?}");
        }
        // U+1F511 is the surrogate pair D83D DD11.
        assert_eq!(utf8_to_utf16le("\u{1F511}"), [0x3D, 0xD8, 0x11, 0xDD]);
    }

    #[test]
    fn utf8_to_utf16le_various_unicode() {
        let test_cases = vec![
            "A",
            "AB",
            "Hello",
            "中文",    // Chinese characters
            "русский", // Cyrillic
            "🌍",      // Emoji
            "test123!@#",
        ];

        for input_str in test_cases {
            let input = input_str;
            let result = utf8_to_utf16le(input);

            // Verify it's valid UTF-16LE by decoding it back
            assert_eq!(
                result.len() % 2,
                0,
                "UTF-16LE should have even length for: {}",
                input_str
            );
            let utf16: Vec<u16> = result
                .chunks_exact(2)
                .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                .collect();
            let decoded = String::from_utf16(&utf16).unwrap();
            assert_eq!(decoded, input_str, "Round-trip failed for: {}", input_str);
        }
    }

    #[test]
    fn utf8_to_utf16le_special_chars() {
        let input = "!@#$%^&*()_+-=[]{}|;':\",./<>?";
        let result = utf8_to_utf16le(input);

        // All ASCII special chars should encode to their ASCII value + 0x00
        assert_eq!(result.len(), input.len() * 2);
        for (i, &byte) in input.as_bytes().iter().enumerate() {
            assert_eq!(result[i * 2], byte);
            assert_eq!(result[i * 2 + 1], 0x00);
        }
    }
}
