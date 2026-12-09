# aran-core (Python SDK)

Reference Python SDK for the **Aran** (`.Aran`) encrypted block-storage ecosystem:

- **Block ciphers**: `AES-GCM` (authenticated, random nonce), `AES-GCM-DET` (authenticated, deterministic dedup), `AES` (AES-256-CBC), `NONE`, plus optional legacy ciphers (`BLOWFISH`, `SM4`, `RSA`).
- **Key wrapping**: Password (`PBKDF2-HMAC-SHA256 + AES-256-GCM`) and zero-dependency pure-Python **FIPS 203 post-quantum ML-KEM** (`ml-kem-768` / `ml-kem-1024` + `HKDF-SHA256 + AES-256-GCM`).
- **File & Block API**: `AranFileDefine` / `AranBlockDefine` with random-access read/write/seek and content-addressed block deduplication.
- **P2P UDP swarm**: Pure-stdlib `aran_core.p2p` (STUN v2 NAT keepalive, peer discovery, fragment reassembly, and seeding).

## Installation

```bash
pip install ./python-sdk
# With optional legacy ciphers (Blowfish, SM4, RSA):
pip install "./python-sdk[legacy]"
```

## Quick Example

```python
from aran_core import (
    AranFileDefine,
    engine,
    generate_mlkem_keypair,
    unwrap_key,
    wrap_key_mlkem,
)

engine.storage_path = "/tmp/aran-pool"

ek, dk_seed = generate_mlkem_keypair("ml-kem-768")
f = AranFileDefine(method="AES-GCM-DET", block_size=65536, key=b"my-secret-block-key")
f.write(b"hello post-quantum Aran!")
f.save_file("/tmp/hello.txt.Aran", kem_public_key=ek, kem="ml-kem-768")

r = AranFileDefine()
r.load_file("/tmp/hello.txt.Aran", kem_private_key=dk_seed)
assert r.read() == b"hello post-quantum Aran!"
```

## Testing

```bash
cd python-sdk
python -m unittest discover -s tests -v
# or with pytest:
pytest -v
```
