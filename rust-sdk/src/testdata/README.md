Cross-language `.Aran` block fixtures (64-byte blocks: one full block, one 10-byte tail).

- `python-main.json` — Metafile `main.py` `encrypt_block` (the normative reference; SM4 uses gmssl 3.2.2 PKCS#7 framing, 80-byte ciphertext).
- `go-caddy-aran.json` — Metafile `caddy-aran/aran.EncryptBlock` (SM4 raw ECB, 64-byte ciphertext).

Each entry: `method`, `key`, `block_size`, and `blocks[]` with ciphertext hex, its uppercase SHA-1 and the original plaintext hex.
Generated 2026-11-13; tails are random-padded, so regenerating changes those ciphertexts.
