# Test Vectors and Test Files

This directory contains test vectors and encrypted test files for the `aescrypt-rs` library.

## Test Parameters

All test vectors and encrypted files in this directory use the following parameters:

- **Password**: `"Hello"`
- **PBKDF2 Iterations**: `5`

These low iteration counts are used to keep tests fast. Performance testing with higher iteration counts is done in the `benches/` directory.

## Test Vectors (JSON Files)

The JSON files contain known plaintext/ciphertext pairs for cryptographic verification:

- `test_vectors_v0.json` - AES Crypt v0 format test vectors (21 vectors)
- `test_vectors_v1.json` - AES Crypt v1 format test vectors (21 vectors)
- `test_vectors_v2.json` - AES Crypt v2 format test vectors (21 vectors)
- `test_vectors_v3.json` - AES Crypt v3 format test vectors (21 vectors)
- `deterministic_test_vectors_v3.json` - Deterministic v3 test vectors, made with fixed salts and IVs (21 vectors)

Each JSON file contains an array of objects with:
- `plaintext`: The original unencrypted data (string)
- `ciphertext_hex`: The encrypted data in hexadecimal format (string)

These vectors are used by:
- `tests/vector_tests.rs` - Vector-based encryption/decryption tests
- `tests/header_tests.rs` - Header parsing tests
- `tests/file_ops_tests.rs` - File I/O tests

## Independent Fixtures (`aescry/`)

`aescry/` holds `.aes` files and known-answer streams from the
[aescry](https://github.com/danielpclark/aescry) crate, written by
independent Python code and checked against the official AES Crypt tool.
Unlike the files above, they use non-ASCII passwords and carry header
extensions. See [`aescry/README.md`](aescry/README.md) and
`tests/aescry_tests.rs`.

## Official CLI Fixtures (`tests/fixtures/official/`)

Files written by the official AES Crypt command-line tool itself live outside
this directory, in [`../fixtures/official/`](../fixtures/official/README.md),
with the CLI version, command, password and plaintext of each. See
`tests/official_cli_tests.rs`.

## Encrypted Test Files (.aes)

The `aes_test_files/` directory contains actual encrypted files generated from the test vectors.

**Location**: This directory is at `tests/test_data/` (top-level in tests) because it's shared across multiple test files, not just vector tests.

### Structure

- `v0/` - 21 encrypted files (v0_test_00.txt.aes through v0_test_20.txt.aes)
- `v1/` - 21 encrypted files (v1_test_00.txt.aes through v1_test_20.txt.aes)
- `v2/` - 21 encrypted files (v2_test_00.txt.aes through v2_test_20.txt.aes)
- `v3/` - 42 encrypted files:
  - 21 regular files (v3_test_00.txt.aes through v3_test_20.txt.aes)
  - 21 deterministic files (v3_deterministic_00.txt.aes through v3_deterministic_20.txt.aes)

These files are used by `tests/file_ops_tests.rs` for integration testing of:
- Direct file decryption
- Round trips through real files
- Re-encrypting v0/v1/v2 files as v3

`tests/verified_decrypt_tests.rs` also checks `decrypt_verified` and `verify`
against every one of them.

## Generation Script

[`scripts/generate_test_files.py`](scripts/generate_test_files.py) writes the
`.aes` files in `aes_test_files/` from the JSON vectors, for v0–v3 and the
deterministic v3 set.

## Usage in Tests

### Vector Tests

The JSON test vectors are loaded and used in `tests/vector_tests.rs` to verify:
- Encryption produces expected ciphertext
- Decryption recovers original plaintext
- Round-trip encryption/decryption works correctly
- All versions (v0-v3) are properly supported

### File Operation Tests

The `.aes` files are used in `tests/file_ops_tests.rs` to test:
- Decryption of actual encrypted files
- Round trips and re-encryption as v3 through real files

## Notes

- The low iteration count (5) is intentional for fast test execution
- Production code should use higher iteration counts (the default is 600,000)
- All test files can be decrypted with password `"Hello"`
- The deterministic v3 files use fixed salts/IVs for reproducible encryption

