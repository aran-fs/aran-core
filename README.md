<div align="center">

<a href="https://aran.ivjn.us">
  <img src="docs/banner.svg" alt="aran-core — Multi-Language Encrypted Block-Storage SDKs" width="640" />
</a>

<br />

[![Go Reference](https://pkg.go.dev/badge/github.com/aran-fs/aran-core.svg)](https://pkg.go.dev/github.com/aran-fs/aran-core)
[![CI](https://github.com/aran-fs/aran-core/actions/workflows/ci.yml/badge.svg)](https://github.com/aran-fs/aran-core/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

> **Official Website:** [https://aran.ivjn.us](https://aran.ivjn.us) · **Cross-Platform CLI:** [aran-fs/aran-cli](https://github.com/aran-fs/aran-cli) (`npx aran-cli`) · **Format Spec:** [docs/ARAN-FORMAT.md](docs/ARAN-FORMAT.md)

Core multi-language SDKs for the **Aran** (`.Aran`) encrypted block-storage ecosystem — unified across **Go**, **Rust**, **Android (Kotlin)**, **Python**, and **JavaScript / TypeScript**.

## Cross-Language Feature Alignment

| Capability | Go (`aran/`) | Rust (`rust-sdk/`) | Android (`android-sdk/`) | Python (`python-sdk/`) | JS / TS (`js-sdk/`) |
|---|:---:|:---:|:---:|:---:|:---:|
| `AES-GCM` (randomized AEAD) | ✅ | ✅ | ✅ | ✅ | ✅ |
| `AES-GCM-DET` (deterministic dedup AEAD) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Legacy ciphers (`AES`, `BLOWFISH`, `SM4`, `RSA`, `NONE`) | ✅ (SM4 dual-frame) | ✅ (SM4 dual-frame) | ✅ (SM4 dual-frame) | ✅ (SM4 dual-frame) | `AES`, `NONE` |
| Password `key_wrap` (`PBKDF2-SHA256 + AES-256-GCM`) | ✅ R/W | ✅ R/W | ✅ R/W | ✅ R/W | ✅ R/W |
| Post-Quantum `ML-KEM-768` / `ML-KEM-1024` `key_wrap` (FIPS 203) | ✅ R/W | ✅ R/W | ✅ R/W | ✅ R/W | ✅ R/W |
| Block encryption & `.Aran` manifest creation | ✅ | ✅ | ✅ | ✅ | ✅ |
| UDP P2P block swarm | ✅ Fetch + Seed | ✅ Fetch + Seed | ✅ Fetch + Seed | ✅ Fetch + Seed | — |

All five SDKs are verified byte-for-byte against the shared cross-language test fixture in [`docs/canonical-vectors.json`](docs/canonical-vectors.json) and the normative specification in [`docs/ARAN-FORMAT.md`](docs/ARAN-FORMAT.md).

---

## 1. Go SDK (Root Module)

- **`github.com/aran-fs/aran-core/aran`** — `.Aran` manifest parser/serializer, `AES-GCM`, `AES-GCM-DET`, `AES`, `BLOWFISH`, `SM4` (dual-framing), `RSA`, `NONE`, password + FIPS 203 `ML-KEM-768/1024` `key_wrap` (stdlib `crypto/mlkem`), streaming `Reader`, and `EncryptStream`.
- **`github.com/aran-fs/aran-core/cache`** — `TieredCache` (in-memory LRU + persistent disk LRU with hot limit resizing).
- **`github.com/aran-fs/aran-core/p2p`** — UDP STUN v2 NAT discovery, peer discovery client, `0xADAD` UDP block swarm & rate-limited seeder.
- **`github.com/aran-fs/aran-core/protocol`** — Shared `ClientConfig`, `Tenant`, block-source constants, and path helpers.

```bash
go get github.com/aran-fs/aran-core
```

## 2. Rust SDK (`rust-sdk/`)

Async Rust crate (`aran-core`) supporting all 7 `.Aran` cipher methods (`AES-GCM`, `AES-GCM-DET`, `AES`, `BLOWFISH`, `SM4`, `RSA`, `NONE`), password & pure-Rust FIPS 203 `ML-KEM-768/1024` `key_wrap`, block encryption + manifest serialization, shared disk LRU cache, mirrored HTTP fetches, and the UDP P2P swarm & seeder.

```toml
[dependencies]
aran-core = { git = "https://github.com/aran-fs/aran-core.git", tag = "v0.2.0" }
```

## 3. Android SDK (`android-sdk/`)

Native Kotlin/Android library (`org.fos.aran:aran`) for reading and writing `.Aran` encrypted files with `AES-GCM`, `AES-GCM-DET`, `ML-KEM-768/1024`, local block pools, mirrored HTTP reads, and UDP P2P swarming. See [`android-sdk/README.md`](android-sdk/README.md).

```groovy
dependencies {
    implementation 'org.fos.aran:aran:0.2.0'
}
```

## 4. Python SDK (`python-sdk/`)

Reference Python engine (`aran-core`) with all 7 cipher methods, zero-dependency pure-Python FIPS 203 `ML-KEM-768/1024`, `AranFileDefine` / `AranBlockDefine` random-access API, and pure-stdlib UDP P2P resolver. See [`python-sdk/README.md`](python-sdk/README.md).

```bash
pip install ./python-sdk
# Optional legacy ciphers (Blowfish, SM4, RSA):
pip install "./python-sdk[legacy]"
```

## 5. JavaScript / TypeScript SDK (`js-sdk/`)

Zero-dependency ESM / CJS / TypeScript SDK (`@aran-fs/core`) for Node.js 18+, browsers, Service Workers, Chrome extensions, and edge runtimes — supporting `AES-GCM`, `AES-GCM-DET`, `AES`, `NONE`, password + pure-JS FIPS 203 `ML-KEM-768/1024` `key_wrap`, `encryptFile`, and `aran://` link resolution. See [`js-sdk/README.md`](js-sdk/README.md).

```bash
cd js-sdk && npm test
```

---

## Testing All SDKs

```bash
# Go SDK
go test -race -v ./...

# Rust SDK
cargo test --manifest-path rust-sdk/Cargo.toml

# Python SDK
PYTHONPATH=python-sdk python -m unittest discover -s python-sdk/tests -v

# JavaScript / TypeScript SDK
npm --prefix js-sdk test

# Android SDK
cd android-sdk && ./gradlew :aran:testDebugUnitTest :aran:lintDebug :aran:assembleRelease
```

## License

[MIT](LICENSE)
