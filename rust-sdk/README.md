# aran-core (Rust SDK)

Async Rust library (`aran-core`) for reading and writing the `.Aran` encrypted block-storage format.

## Features

- **All 7 block ciphers**: `AES-GCM` (randomized AEAD), `AES-GCM-DET` (deterministic deduplicating AEAD), `AES` (legacy CBC), `BLOWFISH`, `SM4` (dual-frame PKCS#7 / raw ECB), `RSA` (chunked PKCS#1 v1.5), and `NONE`.
- **Key wrapping (`key_wrap`)**: Password (`PBKDF2-HMAC-SHA256 + AES-256-GCM`) and pure-Rust FIPS 203 **ML-KEM-768 / ML-KEM-1024** (`HKDF-SHA256 + AES-256-GCM`).
- **High-level writer & streaming reader**: `encrypt_bytes`, `write_file`, and `Session` (range streaming, prefetching, memory LRU, and disk cache).
- **Composable block sources**: `LocalPool`, `HttpMirrors` (mirror failover & retries), `Fallback`, `Session::open_with_source` for custom `BlockSource` implementations, and native UDP P2P swarm + seeder.

## Installation

```toml
[dependencies]
aran-core = "0.2.0"
# Or directly from GitHub:
# aran-core = { git = "https://github.com/aran-fs/aran-core.git", tag = "v0.2.0" }
```

## Quick Example (Encrypt & Stream Read with ML-KEM)

```rust
use aran_core::{
    generate_mlkem_keypair, write_file, Credentials, Method, MlKemAlgorithm, Options, Origin,
    Session, WriteOptions,
};
use futures_util::StreamExt;
use std::io::Cursor;

# async fn demo(dir: &std::path::Path) -> anyhow::Result<()> {
let (ek, dk_seed) = generate_mlkem_keypair(MlKemAlgorithm::MlKem768)?;
let pool_dir = dir.join("meta");
let manifest_path = dir.join("secret.txt.Aran");

let opts = WriteOptions {
    method: Method::AesGcmDet,
    block_size: 64 * 1024,
    wrap_kem_public_key: Some(ek),
    wrap_kem: MlKemAlgorithm::MlKem768,
    ..Default::default()
};
write_file(Cursor::new(b"hello post-quantum Aran Rust SDK!"), &pool_dir, &manifest_path, &opts)?;

let session = Session::open_with_credentials(
    Origin::Path(manifest_path),
    Options::default(),
    Credentials {
        key: None,
        secret: Some(dk_seed.to_vec()),
    },
)
.await?;
let plaintext: Vec<u8> = session
    .clone()
    .stream(0, session.size() - 1)
    .map(|chunk| chunk.unwrap().to_vec())
    .concat()
    .await;
assert_eq!(plaintext, b"hello post-quantum Aran Rust SDK!");
# Ok(())
# }
```

## Testing

```bash
cd rust-sdk
cargo test
cargo clippy --all-targets -- -D warnings
```
