# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in any `aran-core` SDK (Go, Rust, Android, Python, or JS/TS), please **do not** open a public GitHub issue with exploit details.

Instead:
- Use GitHub **Private Vulnerability Reporting** (**Security → Advisories → Report a vulnerability**) on `aran-fs/aran-core`.
- Include the affected SDK/version, reproduction steps, and impact assessment.

## Cryptographic & Operational Guidance

1. **Cipher tiers**:
   - Prefer `AES-GCM` or `AES-GCM-DET` paired with a randomly generated 32-byte key wrapped via `ML-KEM-768` / `ML-KEM-1024` (`key_wrap`) or a high-entropy password (`PBKDF2-SHA256`).
   - Legacy `AES` (CBC with fixed IV), `BLOWFISH`, `SM4`, `RSA`, and `NONE` exist for backward compatibility only and do not provide AEAD integrity.
2. **Never rely on the default placeholder key** (`Yes,We_Loving_U.`) for confidential data.
3. **Keep ML-KEM decapsulation seeds out-of-band**: Never place reusable 64-byte ML-KEM private seeds in URL query strings (`?pass=`), logs, or public manifests.
4. **Constant-time implementations**: For shared multi-tenant servers repeatedly decapsulating with long-lived ML-KEM private keys, prefer Go's stdlib `crypto/mlkem` or Android's BouncyCastle FIPS 203 backend rather than the pure-Python / pure-JS portable implementations.
5. **SHA-1 content addressing**: Block identifiers use SHA-1 strictly for legacy pool compatibility; `AES-GCM` and `AES-GCM-DET` enforce 128-bit GCM authentication tags independently of SHA-1.
