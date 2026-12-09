# Contributing to aran-core

Thank you for contributing to `aran-core`! Because all five SDKs share a binary wire and manifest format, interoperability is our highest priority.

## Rules of the Road

1. **Specification first**: Any change touching manifest parsing, cipher framing, key derivation, `key_wrap`, or P2P wire packets MUST match [`docs/ARAN-FORMAT.md`](docs/ARAN-FORMAT.md) and pass [`docs/canonical-vectors.json`](docs/canonical-vectors.json) across all five SDKs byte-for-byte.
2. **Preserve zero-byte & boundary semantics**: Empty files use the single sentinel entry `["<HASH>,0"]` with `size: 0`; multi-block `data_size == 0` entries and empty `block_list: []` must be rejected.
3. **Respect ML-KEM key hygiene**: Never embed decapsulation seeds in manifests or URL query parameters.

## Running All SDK Tests

```bash
# Go SDK
go test -race -v ./... && go vet ./...

# Rust SDK
cargo test --manifest-path rust-sdk/Cargo.toml
cargo clippy --manifest-path rust-sdk/Cargo.toml --all-targets -- -D warnings

# Python SDK
cd python-sdk && pip install -e ".[dev]" && pytest -v

# JavaScript / TypeScript SDK
npm --prefix js-sdk test

# Android SDK (requires JDK 17 + Android SDK)
cd android-sdk && ./gradlew :aran:testDebugUnitTest :aran:lintDebug :aran:assembleRelease
```
