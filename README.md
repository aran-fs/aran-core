# aran-core

Core Go library for the **Aran** encrypted block-storage ecosystem (`.Aran` manifests, streaming encryption/decryption, two-tier block LRU cache, P2P UDP block swarm, and shared protocol types).

## Packages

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

## Installation

```bash
go get github.com/aran-fs/aran-core
```

## Example: Decrypt & Download from `cdn.ivjn.us`

See [`examples/cdn-download/main.go`](examples/cdn-download/main.go):

```bash
go run ./examples/cdn-download -manifest ./demo.mp4.Aran -cdn https://cdn.ivjn.us -out ./demo.mp4
```

## Testing

```bash
go test -v ./...
```

## License

[MIT](LICENSE)
