# Changelog

All notable changes to `aran-core` are documented in this file.

## [Unreleased]

### Added
- **Go SDK (`aran/`)**: `EncryptOptions.Concurrency` for bounded concurrent block uploads with batched `CheckBlocks` deduplication; strict rejection of mutually exclusive embedding modes and multi-block `data_size == 0` entries.
- **Rust SDK (`rust-sdk/`)**: High-level `encrypt_bytes`, `write_file`, `WriteOptions`, `Session::open_with_source`, public `source::BlockSource` chain types, RSA block encryption support, crate metadata, and `rust-sdk/README.md`.
- **Android SDK (`android-sdk/`)**: Single zero-byte sentinel manifest emission (`["<HASH>,0"]`, `size: 0`), random 32-byte block key generation when wrapping without explicit key (except `RSA`), and updated `android-sdk/README.md`.
- **Python SDK (`python-sdk/`)**: Pluggable `aran_core.sources` (`BlockSource`, `LocalBlockStore`, `HttpBlockSource`, `P2PBlockSource`, `FallbackBlockSource`), per-instance `storage_path` and `block_source` parameters on `AranBlockDefine` / `AranFileDefine`, sequential cursor advancement on `read()` / `write()`, cross-platform default temp pool path, canonical zero-byte sentinel output, and `tests/test_p2p.py`.
- **JS/TS SDK (`js-sdk/`)**: Streaming & random-access APIs (`createReader`, `decryptStream`, `encryptStream`), zero-byte sentinel emission in `encryptFile`, `parseBlockEntry` uppercase hash normalization and extra-field tolerance, `normalizeManifest` empty `block_list` rejection, and `test/vectors.test.mjs`.
- **Release & Docs**: GitHub Actions workflows for npm (`publish-npm.yml`) and crates.io (`publish-crates.yml`), updated `ARAN-FORMAT.md`, runnable PQC examples (`examples/python-pqc/`, `examples/js-pqc/`), and repository health docs.

### Fixed
- **Rust P2P**: Improved 2-peer blame detection when the innocent first solo retry verifies cleanly.

## [0.2.0] - 2026-12-08

- Unified all 5 SDKs (Go, Rust, Android, Python, JS/TS) on `AES-GCM`, `AES-GCM-DET`, `PBKDF2-SHA256` `key_wrap`, and FIPS 203 `ML-KEM-768` / `ML-KEM-1024` `key_wrap` against `docs/canonical-vectors.json`.
- Added SM4 dual-framing reader compatibility across Python, Go, Rust, and Android.
