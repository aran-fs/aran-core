# aran-core

[![Go Reference](https://pkg.go.dev/badge/github.com/aran-fs/aran-core.svg)](https://pkg.go.dev/github.com/aran-fs/aran-core)
[![CI](https://github.com/aran-fs/aran-core/actions/workflows/ci.yml/badge.svg)](https://github.com/aran-fs/aran-core/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Official Website:** [https://aran.ivjn.us](https://aran.ivjn.us) · **Cross-Platform CLI:** [aran-fs/aran-cli](https://github.com/aran-fs/aran-cli) (`npx aran-cli`)

Core libraries for the **Aran** encrypted block-storage ecosystem (`.Aran` manifests, streaming encryption/decryption, two-tier block LRU cache, P2P UDP block swarm, and shared protocol types) — including Go packages, Rust crate (`aran-core`), and the native Android/Kotlin SDK.

## Go Packages

- **`github.com/aran-fs/aran-core/aran`**
  - `.Aran` manifest parser & serializer (`ParseManifest`, `(*Manifest).Marshal`)
  - Streaming random-access decryption (`Reader` implementing `io.ReadSeeker`) and block-deduplicating encryption (`EncryptStream`)
  - Supported ciphers: `AES-256-CBC`, `SM4`, `BLOWFISH`, `RSA`, `NONE`, plus `PBKDF2-SHA256 + AES-256-GCM` `key_wrap`
- **`github.com/aran-fs/aran-core/cache`**
  - `TieredCache`: in-memory LRU + persistent disk LRU cache for ciphertext blocks, with hot limit resizing and hit-rate telemetry
- **`github.com/aran-fs/aran-core/p2p`**
  - UDP STUN v2 NAT discovery, BlockServer `/p2p/*` peer discovery client, `0xADAD` UDP block transfer wire protocol, sliding-window fragment reassembly, and rate-limited local-cache seeding
- **`github.com/aran-fs/aran-core/protocol`**
  - Shared `ClientConfig`, `Tenant`, block-source constants, `.Aran` path normalization helpers, and human-readable byte-size parsing

### Go Installation

```bash
go get github.com/aran-fs/aran-core
```

### Example: Decrypt & Download from `cdn.ivjn.us`

See [`examples/cdn-download/main.go`](examples/cdn-download/main.go):

```bash
go run ./examples/cdn-download -manifest ./demo.mp4.Aran -cdn https://cdn.ivjn.us -out ./demo.mp4
```

## Rust SDK (`rust-sdk/`)

Async Rust crate (`aran-core`) supporting `.Aran` manifest parsing, all five ciphers (`AES`, `BLOWFISH`, `SM4`, `RSA`, `NONE`), shared disk LRU block cache, mirrored HTTP fetches with retries/warming, and the UDP P2P block swarm & seeder.

### Cargo Installation

```toml
[dependencies]
aran-core = { git = "https://github.com/aran-fs/aran-core.git", tag = "v0.1.4" }
```

## Android SDK (`android-sdk/`)

Native Kotlin/Android library (`org.fos.aran:aran`) for reading and writing `.Aran` encrypted files with local block pools, mirrored HTTP reads, and UDP P2P block swarming. See [`android-sdk/README.md`](android-sdk/README.md) for full API docs.

### Gradle Installation

Add the repository hosted on the `maven` branch of this repo in `settings.gradle` / `settings.gradle.kts`:

```groovy
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven {
            url 'https://raw.githubusercontent.com/aran-fs/aran-core/maven'
            content {
                includeGroup 'org.fos.aran'
            }
        }
    }
}
```

Then depend on the AAR in your module `build.gradle`:

```groovy
dependencies {
    implementation 'org.fos.aran:aran:0.1.3'
}
```

## Testing

```bash
# Go packages
go test -v ./...

# Rust SDK
cargo test --manifest-path rust-sdk/Cargo.toml

# Android SDK
cd android-sdk && ./gradlew :aran:testDebugUnitTest :aran:lintDebug :aran:assembleRelease
```

## License

[MIT](LICENSE)
