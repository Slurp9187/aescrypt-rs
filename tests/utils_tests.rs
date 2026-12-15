//! `tests/utils_tests.rs`
//! Unit tests for utility functions

// Test crate: helpers and fixtures are explained by the tests that use them.
#![allow(clippy::missing_docs_in_private_items)]

use aescrypt_rs::utilities::xor_blocks;

#[test]
fn xor_blocks_basic() {
    let block_a = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F,
    ];
    let block_b = [
        0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE,
        0xFF,
    ];
    let mut output = [0u8; 16];

    xor_blocks(&block_a, &block_b, &mut output);

    let expected = [0xF0; 16];
    assert_eq!(output, expected);
}

#[test]
fn xor_blocks_zeros() {
    let block_a = [0u8; 16];
    let block_b = [0xFFu8; 16];
    let mut output = [0u8; 16];

    xor_blocks(&block_a, &block_b, &mut output);

    assert_eq!(output, [0xFFu8; 16]);
}

#[test]
fn xor_blocks_identity() {
    let block = [0x42u8; 16];
    let zeros = [0u8; 16];
    let mut output = [0u8; 16];

    xor_blocks(&block, &zeros, &mut output);

    assert_eq!(output, block);
}

#[test]
fn xor_blocks_self_xor() {
    let block = [0x55u8; 16];
    let mut output = [0u8; 16];

    xor_blocks(&block, &block, &mut output);

    // XORing with itself should produce zeros
    assert_eq!(output, [0u8; 16]);
}

#[test]
fn xor_blocks_commutative() {
    let block_a = [0xAAu8; 16];
    let block_b = [0x55u8; 16];
    let mut output1 = [0u8; 16];
    let mut output2 = [0u8; 16];

    xor_blocks(&block_a, &block_b, &mut output1);
    xor_blocks(&block_b, &block_a, &mut output2);

    // XOR is commutative
    assert_eq!(output1, output2);
}

#[test]
fn xor_blocks_patterns() {
    // Test various patterns
    let patterns = vec![
        ([0x00u8; 16], [0xFFu8; 16], [0xFFu8; 16]),
        ([0xFFu8; 16], [0xFFu8; 16], [0x00u8; 16]),
        ([0xAAu8; 16], [0x55u8; 16], [0xFFu8; 16]),
        ([0x55u8; 16], [0xAAu8; 16], [0xFFu8; 16]),
    ];

    for (block_a, block_b, expected) in patterns {
        let mut output = [0u8; 16];
        xor_blocks(&block_a, &block_b, &mut output);
        assert_eq!(output, expected);
    }
}

#[test]
fn xor_blocks_incremental() {
    let mut block_a = [0u8; 16];
    let block_b = [1u8; 16];
    let mut output = [0u8; 16];

    // Initialize block_a with incrementing values
    for (i, val) in block_a.iter_mut().enumerate() {
        *val = i as u8;
    }

    xor_blocks(&block_a, &block_b, &mut output);

    // Each byte should be XORed with 1
    for (i, &val) in output.iter().enumerate() {
        assert_eq!(val, i as u8 ^ 1);
    }
}

#[test]
fn xor_blocks_reversible() {
    let original = [
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    let key = [
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99,
    ];
    let mut encrypted = [0u8; 16];
    let mut decrypted = [0u8; 16];

    // Encrypt: original XOR key
    xor_blocks(&original, &key, &mut encrypted);

    // Decrypt: encrypted XOR key (should get original back)
    xor_blocks(&encrypted, &key, &mut decrypted);

    assert_eq!(decrypted, original);
}
