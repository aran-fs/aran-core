# The `.Aran` format specification

This document defines the on-disk / on-the-wire format of the **fos** content-addressable, block-based encrypted storage system: the `.Aran` manifest, the block pool, and the block cipher framing. It is normative enough to implement a conformant reader/writer from scratch.

The Python SDK in [`python-sdk/aran_core/engine.py`](../python-sdk/aran_core/engine.py) is the **reference implementation**. The Go package [`aran/`](../aran/), Rust crate [`rust-sdk/`](../rust-sdk/), Android library [`android-sdk/`](../android-sdk/), and JavaScript/TypeScript SDK ([`js-sdk/aes.js`](../js-sdk/aes.js) + [`js-sdk/aran-core.js`](../js-sdk/aran-core.js)) are multi-language SDKs verified against the shared vectors in [`canonical-vectors.json`](canonical-vectors.json). AES and AES-GCM-DET conformance require **byte-identical** output under §7; existing Python and Go SM4 framing differs (§4.5), and RSA encryption is randomized (§4.6). Where this document and the reference implementation disagree, update both together with a shared vector test.

> ⚠️ **Legacy ciphers are not secure cryptography.** The legacy `AES` (fixed-IV CBC), `BLOWFISH`/`SM4` (ECB), and `RSA` (PKCS#1 v1.5) methods plus the hardcoded default key/IV/RSA keypair provide *encryption at rest + deduplication*, not confidentiality against a determined adversary. For modern authenticated encryption and post-quantum key encapsulation, use **`AES-GCM`** (or **`AES-GCM-DET`** when block deduplication is required) with a high-entropy secret block key and **`ml-kem-768` / `ml-kem-1024`** `key_wrap`. See [Security model](#security-model).

---

## 1. Model & terminology

```
plaintext file ──split──► [chunk][chunk][chunk]        (each ≤ block_size bytes)
                             │      │      │
                          encrypt encrypt encrypt        (pad to block_size, then cipher)
                             ▼      ▼      ▼
                          [cipher][cipher][cipher]        (each block_size bytes for AES/BLOWFISH; SM4/RSA see §4)
                             │      │      │
                          SHA1() SHA1() SHA1()            (uppercase hex of the CIPHERTEXT)
                             ▼      ▼      ▼
   block pool:            <HASH> <HASH> <HASH>            (filename == hash → automatic dedup)

   manifest  <name>.Aran (JSON):
     { "block_list": ["<HASH>,<data_size>", …], "block_size", "method", "size" }
```

| Term | Meaning |
|------|---------|
| **block** | A fixed-size slice of the plaintext (`block_size` bytes; the last one may be shorter). |
| **ciphertext block** | A block after padding + encryption. This is what gets stored and hashed. |
| **content address** | The uppercase-hex SHA-1 of a ciphertext block. It is the block's identity **and** its filename. |
| **block pool** | A flat directory of ciphertext blocks named by their content address. Shared across all files → identical ciphertext blocks are stored once. |
| **manifest** | A per-file JSON document (`<name>.Aran`) listing the ordered block hashes + the metadata needed to reconstruct the original. |

**Content addressing is over ciphertext.** A block's identity depends on `(method, key, block_size, plaintext, padding)`. Changing the key or method changes *every* hash, so a manifest is only valid together with the exact `(method, key, block_size)` it was written with. By default the **key is not stored** in the manifest — the reader supplies it out of band. A manifest MAY optionally *embed* the key, either in plaintext or password-wrapped (§2.5).

---

## 2. Manifest file

### 2.1 Naming

- A manifest for a file named `NAME` is stored as `NAME.Aran` (e.g. `movie.mp4` → `movie.mp4.Aran`).
- The extension is matched **case-insensitively** on read (`.Aran`, `.aran`, `.ARAN` all accepted). New manifests are written with the canonical `.Aran`.

### 2.2 JSON schema

A manifest is a single JSON object. Whitespace is insignificant (standard JSON — the Python writer emits spaced separators, the Go writer emits compact; both are valid).

| Key | Type | Required (write) | Reader default | Meaning |
|-----|------|:---:|---|---------|
| `block_list` | array of string | **yes** | — (empty ⇒ invalid) | Ordered block records, one per block (§2.3). |
| `block_size` | integer | **yes** | `4194304` (4 MiB) | The split/padding size in bytes used when the file was written. |
| `method` | string | **yes** | `"AES"` | Cipher name (§4): `AES`, `AES-GCM`, `AES-GCM-DET`, `BLOWFISH`, `SM4`, `RSA`, or `NONE`. |
| `size` | integer | **yes** | Σ `data_size` | Total plaintext length of the original file in bytes. |
| `key` / `key_wrap` | string / object | no | — (absent) | **Optional** embedded key material (§2.5): a plaintext `key` **or** a password-wrapped `key_wrap`. At most one; omitted by default. |

Readers SHOULD be lenient about missing optional-on-read fields as noted, but MUST reject an empty or absent `block_list`. Unknown keys SHOULD be ignored.

### 2.3 `block_list` entry grammar

Each entry is a **string** (not an object), holding a hash and plaintext span separated by a comma, with an optional `@offset` for packed sub-block slices:

```
entry      = HASH "," data_size [ "@" offset ]
HASH       = 40 * HEXDIG        ; uppercase SHA-1 hex of the ciphertext block
data_size  = 1*DIGIT            ; decimal count of REAL plaintext bytes in this slice
offset     = 1*DIGIT            ; optional 0-based byte offset inside decrypted block (omit when 0)
```

- Split on the **first** comma only (a hash never contains a comma). Split the size field on `@` into `data_size` (required) and optional `offset` (defaults to `0`; both MUST match `1*DIGIT` ASCII decimals with no sign or whitespace).
- **Fail-closed legacy safety**: `@offset` intentionally lives inside the `data_size` token (rather than a 3rd comma column or extra JSON field) so older readers that split extra commas or ignore unknown JSON keys strictly fail parsing instead of silently decrypting from offset `0` (which could expose another packed file's bytes).
- **Bounds & packing rules (A2)**:
  - Canonical writers omit `@0` when `offset == 0` (`HASH,data_size`), remaining 100% byte-identical for standard files.
  - Every entry MUST satisfy `0 <= offset <= block_size` and `offset + data_size <= block_size`.
  - A 0-byte file has a single sentinel `HASH,0` with `offset == 0` (`size == 0`); multi-entry manifests MUST have `data_size >= 1` in every entry.
  - For any non-final entry (`i < len(block_list) - 1`), `data_size < block_size` is valid **only when `offset > 0`** (a packed sub-block extent beginning inside a shared block). An un-offset short interior entry (`offset == 0 && data_size < block_size`) remains invalid.
- The order of entries is the order of the plaintext. For entry `i`, readers slice `decrypt(block)[offset : offset + data_size]` and concatenate across entries in order.

### 2.4 Example (illustrative — hashes elided)

```json
{
  "block_list": [
    "5DA29ECB0F0F1E2A3B4C5D6E7F8091A2B3C4D5E6,4194304",
    "6FB44504A1B2C3D4E5F60718293A4B5C6D7E8F90,4194304",
    "FD5A3A1C0011223344556677889900AABBCCDDEE,1523712@2097152"
  ],
  "block_size": 4194304,
  "method": "AES-GCM-DET",
  "size": 9912320
}
```

This describes a 9 912 320-byte file: two full 4 MiB blocks + a packed 1 523 712-byte tail stored at byte offset `2097152` inside a shared 4 MiB block (`4194304*2 + 1523712 == 9912320`). When no packing is used, `@offset` is omitted (`HASH,1523712`). *Hashes above are placeholders; authoritative cross-language test vectors live in [`canonical-vectors.json`](canonical-vectors.json).*

### 2.5 Embedded key material (optional)

By default the key is supplied out of band. A manifest MAY instead **carry the key**, via one of two mutually-exclusive optional fields, so a reader can open it without external configuration.

#### `key` — plaintext embedded key

A string holding the block key (UTF-8). Pure convenience: **no confidentiality** — anyone with the manifest can decrypt.

```json
{ …, "method": "AES", "size": 9912320, "key": "my-password" }
```

#### `key_wrap` — password-wrapped or post-quantum ML-KEM-wrapped key

An object holding the block key sealed under either a **password** (PBKDF2-SHA256) or a **post-quantum ML-KEM public key** (FIPS 203 `ml-kem-768` or `ml-kem-1024`). If `"kem"` is absent or empty, the password mode applies; if `"kem"` is present, the ML-KEM mode applies.

##### Mode A: Password wrap (`pbkdf2-sha256`, default when `"kem"` is absent)

```json
"key_wrap": {
  "kdf":    "pbkdf2-sha256",
  "salt":   "<base64>",      // 16 random bytes
  "iter":   200000,          // PBKDF2 iterations
  "cipher": "aes-256-gcm",
  "nonce":  "<base64>",      // 12 random bytes
  "wrapped":"<base64>"       // AES-256-GCM: ciphertext ‖ 16-byte tag, of the key
}
```

Wrap / unwrap (fixed parameters, **no AAD**, so every language agrees byte-for-byte):

1. `KEK = PBKDF2-HMAC-SHA256(password, salt, iter, dkLen=32)`
2. `wrapped = AES-256-GCM-Seal(key=KEK, nonce, plaintext=blockKey)`, stored as `ciphertext ‖ tag` (the WebCrypto / Go `Seal` layout; Python appends the 16-byte tag to the ciphertext).
3. Unwrap derives the same `KEK` and `AES-256-GCM-Open`s `wrapped`; a wrong password fails the GCM tag → error (this *is* the password check).

##### Mode B: Post-quantum ML-KEM wrap (`ml-kem-768` / `ml-kem-1024`, FIPS 203)

```json
"key_wrap": {
  "kem":    "ml-kem-768",    // "ml-kem-768" (default) or "ml-kem-1024"
  "kdf":    "hkdf-sha256",
  "cipher": "aes-256-gcm",
  "ct":     "<base64>",      // KEM ciphertext: 1088 bytes (768) or 1568 bytes (1024)
  "salt":   "<base64>",      // 16 random bytes (HKDF salt)
  "nonce":  "<base64>",      // 12 random bytes (AES-GCM nonce)
  "wrapped":"<base64>"       // AES-256-GCM: ciphertext ‖ 16-byte tag, of the key
}
```

Key encodings (FIPS 203 raw bytes, standard Base64 in text channels):

- **Encapsulation key (public key `ek`)**: `1184` bytes for `ml-kem-768`, `1568` bytes for `ml-kem-1024`.
- **Decapsulation key (private key `dk`)**: **64-byte FIPS 203 seed** (`d ‖ z`, 32 + 32 bytes; matches NIST FIPS 203 §6.1, Go `crypto/mlkem`, and BouncyCastle `MLKEMPrivateKeyParameters`). Programmatic APIs accept either the raw 64 bytes or its standard/URL-safe Base64 string. **Never place a reusable ML-KEM decapsulation seed in URL query parameters** (`?pass=` or `?kem_private_key=`), where access logs and browser history retain it; pass it via an HTTP header (`X-Aran-Kem-Private-Key`), local CLI/config/env secret, or an interactive prompt. The Cloudflare edge Worker intentionally disables ML-KEM decapsulation in JavaScript until a constant-time native backend is available.

Wrap / unwrap (fixed parameters, **no AAD**):

1. `Encaps`: `(ss, ct) = ML-KEM.Encaps(ek)` (`ss` is 32 bytes; `ct` is 1088 or 1568 bytes).
2. `info = ASCII("aran-key-wrap-" + kem + "-v1") ‖ SHA256(ct)` (domain-separates the KEM parameter set and binds the KEM ciphertext).
3. `KEK = HKDF-SHA256(ikm=ss, salt=salt, info=info, dkLen=32)`.
4. `wrapped = AES-256-GCM-Seal(key=KEK, nonce=nonce, plaintext=blockKey)` (`ciphertext ‖ 16-byte tag`).
5. `Decaps`: expand the 64-byte seed `dk`, compute `ss = ML-KEM.Decaps(dk, ct)`, re-derive `info` and `KEK`, and `AES-256-GCM-Open` `wrapped`. A wrong decapsulation key triggers ML-KEM implicit rejection (pseudo-random `ss`), which fails the AES-GCM authentication tag.

The block key `K` and the wrapping secret (password `P` or ML-KEM keypair) are **distinct secrets** — wrapping only protects `K`. A stable shared `K` keeps cross-file dedup working (for deterministic block modes). Wrapping the well-known default key gives no real protection: `key_wrap` is meaningful only when `K` is itself secret.

#### Effective-key precedence (every reader)

```
1. explicit key from the caller  (?key= / --key / load_file(key=) / config `key`)  → use it
2. else manifest.key   (plaintext)                                                 → use it
3. else manifest.key_wrap  → unwrap with password (`?pass=` / `--password` / `--password-file` / `ARAN_PASSWORD` / config) or, when `key_wrap.kem` is set, out-of-band ML-KEM decapsulation key (`--kem-private-key` / `--kem-private-key-file` / `ARAN_KEM_PRIVATE_KEY` / `kemPrivateKey`); error if missing/wrong
4. else                                                                             → default key "Yes,We_Loving_U."
```

Secret input channels:
- **Passwords**: `?pass=` (extension / web / Cloudflare Worker links; the Worker also reads `ARAN_PASSWORD`), `--password` / `--password-file` / `ARAN_PASSWORD` (`aran-cli`), `password` directive/option (server/rclone), and `load_file(password=)` / `save_file(password=)` (Python).
- **ML-KEM decapsulation seeds (64-byte FIPS 203 seed)**: MUST be supplied out-of-band (`--kem-private-key` / `--kem-private-key-file` / `ARAN_KEM_PRIVATE_KEY` in `aran-cli`, `kemPrivateKey` in `js-sdk` `createReader()`, `password=` / `aran_credentials` in Python/Rust/Android SDKs). Reusable ML-KEM private seeds MUST NEVER be accepted via URL `?pass=` query parameters.

**Backward compatibility.** A manifest with neither field behaves exactly as before. Readers that predate these fields ignore them (unknown keys) and use their configured key.

**Canonical cross-language vectors** (every implementation reproduces these byte-for-byte):

```
# Password key_wrap (PBKDF2-SHA256 + AES-256-GCM)
key = "my-block-key"   password = "hunter2"   iter = 200000
salt    (b64) = AAECAwQFBgcICQoLDA0ODw==
nonce   (b64) = EBESExQVFhcYGRob
wrapped (b64) = UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w==

# AES-GCM-DET full block (key="my-block-key", block_size=32, plaintext=00..1f)
ciphertext (hex) = ccf48d05eefdf95d7ca21db0f3e2f0f91d8bae71d02cb2076ae4e82bc795ded23eaceaef6f187dad8d5463c7b5943aeeacbdb66f25de554eed2a664a
block SHA-1      = 142905AC238FFD7141ABEFB36138997BE6A44874

# ML-KEM key_wrap (seed=00..3f, encaps m=00..1f, salt=00..0f, nonce=10..1b, key="my-block-key")
dk_seed (b64) = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==
ml-kem-768:  SHA256(ek)=0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9  wrapped=9d7UYaHCRR4wGYLqO3yMHiYgXef278gfBtmPfg==
ml-kem-1024: SHA256(ek)=c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530  wrapped=3RnF5bLs+sk1EspzPbnCMGBNOcsUC8usHRasQA==
```

---

## 3. Block pool & content addressing

- **Filename** of a ciphertext block = `SHA1(ciphertext)` as **uppercase** hexadecimal (40 chars). Nothing else — no extension, no directory nesting.
- **Contents** = the raw ciphertext bytes, exactly as produced by §4. No header, no framing.
- **Writes are idempotent.** If a valid file named by the hash already exists, the writer leaves it untouched. Publish complete blocks atomically; an existing corrupt copy may be atomically replaced with verified bytes.
- **Verification.** Because the name *is* the hash of the bytes, any fetch can be integrity-checked by re-hashing. Implementations MUST verify remote downloads and SHOULD treat a mismatch as a transient failure (it commonly indicates a truncated body or an HTML error page, e.g. a Cloudflare `520`) and retry. On a local mismatch, reject the copy and re-fetch. Do not unlink a pathname based on stale read results: a concurrent writer may already have repaired it.

### 3.1 Remote block location (web / CDN convention)

When blocks are served over HTTP, they live in a `meta/` directory at the **host root**, not beside the manifest:

```
manifest:  https://<host>/<any/path>/<name>.Aran
block:     https://<host>/meta/<HASH>
```

A custom-scheme link `aran://<host>/<path>?key=<k>` (or `web+aran://…`) maps to the manifest at `https://<host>/<path>`, with `?key=` supplying the decryption key (default if absent) and blocks resolved to `https://<host>/meta/<HASH>`. Server components generalise this to an ordered resolver chain (local pool → P2P → CDN `remote_base` → backup CDN); each configured `remote_base` is a full URL prefix to which `<HASH>` is appended.

---

## 4. Block cipher framing

Encryption is applied **per block**, so any block is independently decryptable and any byte range of the file is reachable without processing earlier blocks (this is why seeking/Range streaming is cheap, even for an MP4 whose `moov` atom sits at the end).

### 4.1 Padding (all methods)

Given a block's raw plaintext `P` (`0 < len(P) ≤ block_size`):

1. If `len(P) < block_size`, append `block_size − len(P)` **random** bytes (`os.urandom`). The result `P'` has length `block_size`.
2. Otherwise `P' = P`.
3. **AES and BLOWFISH add no PKCS#7 / PKCS#5 padding.** SM4 framing depends on the implementation (§4.5); RSA adds PKCS#1 v1.5 encoding (§4.6). The true length `len(P)` is recorded as the entry's `data_size`; the reader handles the cipher framing, then slices to `data_size`, discarding the random tail.

`block_size` MUST be a positive multiple of 16 for AES and 8 for BLOWFISH. `AES-GCM` and `AES-GCM-DET` accept any positive `block_size` (ciphertext adds 28 bytes of nonce + tag overhead, so `block_size + 28` MUST fit within any SDK/server block size limit). SM4 alignment depends on framing (§4.5): raw-ECB framing requires a multiple of 16, while PKCS#7-framed SM4 accepts any positive `block_size` (Python, Go, Rust, and Android all support dual-framing on read). The default `4194304` satisfies all these alignment requirements. Empty input (`len(P) == 0`) produces a single zero-data sentinel block (§6).

> Interop note: because padding is random, two encryptions of the *same* short plaintext yield *different* ciphertext (hence different hashes). Except for randomized RSA, dedup works block-for-block on full, identical blocks with the same cipher framing; it does not attempt to dedup differently-padded tails.

### 4.2 Key handling

- If the caller supplies an empty/absent key, the built-in test key `Yes,We_Loving_U.` (16 ASCII bytes) is used.
- For AES and SM4, the supplied key bytes are **repeated then truncated** to the cipher's required length `N`: `derived[i] = key[i mod len(key)]` for `i in [0, N)` when `len(key) < N`, else `key[:N]`. `AES-GCM` and `AES-GCM-DET` derive 32-byte subkeys via **HKDF-SHA256** (§4.8, §4.9). BLOWFISH uses the variable-length rule in §4.4; RSA uses a PEM document (§4.6); NONE ignores the key.

### 4.3 `AES` — AES-256-CBC (the interop default)

This is the method every serving layer supports and the one to implement first.

| Parameter | Value |
|-----------|-------|
| Algorithm | AES-256 in **CBC** mode |
| Key | `derive(key, 32)` per §4.2 (32-byte key ⇒ AES-256) |
| **IV** | The **fixed constant** `Yes,We_Loving_U.` (the 16 ASCII bytes `59 65 73 2C 57 65 5F 4C 6F 76 69 6E 67 5F 55 2E`) — **the same for every block and independent of the key.** |
| Input | `P'` (padded to `block_size`, a multiple of 16) |
| Output | CBC ciphertext, length `== block_size` |

> The IV being a hardcoded constant (equal to the default key's bytes, but used verbatim even when a *different* key is supplied) is a deliberate, load-bearing quirk of the reference engine. A port that derives the IV from the key, or uses a random IV, will produce non-interoperable blocks.

Decryption is the inverse: AES-256-CBC decrypt with the same derived key and fixed IV, then slice to `data_size`.

### 4.4 `BLOWFISH` — Blowfish ECB

After default-key substitution (§4.2), keys shorter than 4 bytes are repeated/truncated to **56** bytes (`(key*56)[:56]`); keys of 4 through 56 bytes are used unchanged; longer keys are truncated to 56 bytes. The 16-byte default key is unchanged. Big-endian. ECB over `P'`, with no additional padding; ciphertext length is `block_size`. Engine-only (not served over HTTP).

### 4.5 `SM4` — SM4 ECB

Key = repeat/truncate to **16** bytes. Engine-only. Two historical ECB framings must be distinguished; their ciphertext is **not byte-identical**:

- **PKCS#7 framing (gmssl 3.2.2 reference):** After random fill to `B = block_size`, appends PKCS#7 padding and encrypts. Ciphertext length is `16 * (floor(B / 16) + 1)`, so aligned `B` produces **B + 16** bytes, including a full padding block. Decryption removes PKCS#7 before slicing to `data_size`.
- **Raw ECB framing:** Encrypts the random-filled `P'` directly without PKCS#7. For aligned `B`, ciphertext length is **B**. Decryption decrypts raw ECB and slices to `data_size`.

For aligned `B`, conformant readers (now implemented across Python, Go, Rust, and Android SDKs) MUST distinguish the two framings strictly by ciphertext length relative to the manifest's `block_size`: `B` is raw ECB, while `B + 16` (or `16 * (floor(B / 16) + 1)`) is PKCS#7-framed ECB. Readers MUST NOT infer PKCS#7 padding from the trailing plaintext bytes of a raw block, which may legitimately resemble PKCS#7. These are interchangeable framings, not separate manifest method names or a new protocol version.

### 4.6 `RSA` — RSA PKCS#1 v1.5, chunked

The `key` is a PEM-encoded RSA key (public for encrypt, private for decrypt). If the default placeholder key is supplied, the engine substitutes an embedded sample keypair (see [`python-sdk/aran_core/engine.py`](../python-sdk/aran_core/engine.py) / [`aran/crypto.go`](../aran/crypto.go)). With `k = byteSize(n)` and `B = block_size`, `P'` is split into chunks of at most `k - 11` bytes (PKCS#1 v1.5 overhead), each encrypted independently and concatenated; decryption chunks by `k`. Ciphertext length is `ceil(B / (k - 11)) * k`, not `block_size`. PKCS#1 v1.5 encryption is randomized even for full blocks, so repeated encryption need not produce identical ciphertext or hashes. Interop requires successful cross-decryption, not ciphertext equality. Engine-only, rarely used.

### 4.7 `NONE` — passthrough

No encryption. `P'` (still random-padded to `block_size`) is stored as-is; the reader slices to `data_size`. Provides dedup + fixed-size framing without confidentiality.

### 4.8 `AES-GCM` — AES-256-GCM (randomized nonce, authenticated)

Authenticated encryption with semantic security (fresh random nonce per block; does **not** deduplicate identical plaintext blocks).

| Parameter | Value |
|-----------|-------|
| Algorithm | AES-256-GCM (128-bit authentication tag, empty AAD) |
| Key derivation | `K_enc = HKDF-SHA256(ikm=key, salt="", info="aran-block-aes-gcm-v1", dkLen=32)` |
| Nonce | 12 random bytes per block (CSPRNG) |
| Input | `P'` (padded to `block_size`, any positive integer; no PKCS#7 padding) |
| Wire frame | `nonce (12B) ‖ ciphertext (len(P') B) ‖ tag (16B)` |
| Output length | `block_size + 28` bytes |

Decryption derives `K_enc`, splits `nonce = C[0:12]` and `ct_and_tag = C[12:]` (must have `len(C) >= 29`), authenticates and decrypts via AES-256-GCM, and slices to `data_size`. Tag verification failure MUST return an error and emit no plaintext.

### 4.9 `AES-GCM-DET` — AES-256-GCM (deterministic nonce, authenticated dedup)

Authenticated encryption with deterministic per-block nonce so full identical blocks under the same key produce identical ciphertext and deduplicate in the block pool (note: reveals equality of identical full plaintext blocks encrypted under the same key).

| Parameter | Value |
|-----------|-------|
| Algorithm | AES-256-GCM (128-bit authentication tag, empty AAD) |
| Encryption key | `K_enc = HKDF-SHA256(ikm=key, salt="", info="aran-block-aes-gcm-det-enc-v1", dkLen=32)` |
| Nonce key | `K_nonce = HKDF-SHA256(ikm=key, salt="", info="aran-block-aes-gcm-det-nonce-v1", dkLen=32)` |
| Nonce | `HMAC-SHA256(key=K_nonce, msg=P')[0:12]` (first 12 bytes) |
| Input | `P'` (padded to `block_size`, any positive integer; no PKCS#7 padding) |
| Wire frame | `nonce (12B) ‖ ciphertext (len(P') B) ‖ tag (16B)` |
| Output length | `block_size + 28` bytes |

Decryption derives `K_enc` (using `info="aran-block-aes-gcm-det-enc-v1"`), splits `nonce = C[0:12]` and `ct_and_tag = C[12:]`, authenticates and decrypts via AES-256-GCM, and slices to `data_size`.

### 4.10 Serving-layer restriction

Although the engine supports all seven methods, **decrypted serving paths in caddy-aran and aran-server, and the JS/Worker decryptors, accept `AES`, `AES-GCM`, and `AES-GCM-DET`**. Legacy non-AES manifests (`BLOWFISH`, `SM4`, `RSA`, `NONE`) are readable through the Python engine, the rclone backend, or explicitly opted-in Android native clients. Android defaults to allowing `AES`, `AES-GCM`, and `AES-GCM-DET`, and can fetch raw ciphertext over HTTP/P2P and decrypt other allowed methods locally when opted in. Raw-block transport doesn't impose a cipher restriction. New manifests intended for the web player, edge decryptor, or extension path MUST use `AES`, `AES-GCM`, or `AES-GCM-DET`.

---

## 5. Algorithms

### 5.1 Write (encode a file)

```
block_size := 4 MiB (or caller's choice; multiple of 16 required for AES/SM4, multiple of 8 for BLOWFISH, any positive integer for AES-GCM/AES-GCM-DET/NONE)
entries := []
for each chunk P of the plaintext, in order, of length block_size
        (the final chunk may be shorter):
    P'   := pad(P, block_size)                 # §4.1
    C    := encrypt(P', method, key)           # §4.3–4.9
    H    := UPPERCASE_HEX(SHA1(C))
    save_block(pool, H, C)                      # idempotent; skip if exists
    entries.append(H + "," + len(P))           # data_size = un-padded length
write_manifest(NAME + ".Aran", {
    block_list: entries,
    block_size: block_size,
    method:     method,
    size:       total_plaintext_length,
})
```

### 5.2 Read (reconstruct a file)

```
m := parse_manifest(NAME + ".Aran")            # §2, apply reader defaults
out := empty
for each "H,data_size[@offset]" in m.block_list:
    C := resolve_block(H)                       # local pool → cache → remote; verify SHA1(C)==H
    F := decrypt(C, m.method, key)              # full block_size plaintext frame (§4)
    P := F[offset : offset + data_size]         # slice sub-block extent (trimmed at m.size)
    append P to out
assert len(out) == m.size                       # sanity
```

### 5.3 Random access (Range / seek)

To read plaintext bytes `[start, end)` without materialising the whole file:

- For uniform manifests (every entry except possibly the last has `data_size == block_size`): compute `start_block = start // block_size` and `end_block = (end - 1) // block_size` in `O(1)`.
- For manifests with packed variable-length extents (A2): compute cumulative file spans `[span_start_i, span_start_i + data_size_i)` and locate the starting entry via `O(log N)` binary search, walking forward until `[start, end)` is satisfied.

Within each covered entry `i`, slice the decrypted block frame at `entry.offset + local_offset` (not `0 + local_offset`). Caching full decrypted block frames by `H` ensures multiple slices inside the same shared physical block only decrypt once.

### 5.4 Sub-block packing & security boundary

When storing many small files (< `block_size`) or compacting non-aligned tail blocks from large files, writers MAY pack plaintext slices from multiple files sharing the **exact same `(method, block_key, block_size)` encryption domain** into shared `block_size` ciphertext blocks (`hybrid` / `ffd` / `stream` bin packing), leaving full interior `block_size` blocks untouched. Each file retains an independent `.Aran` manifest referencing `HASH,data_size@offset` entries (with `@0` omitted).

- **Transport & cache invariance**: physical ciphertext blocks remain standard content-addressed `block_size` blobs. Local disk/memory caches, CDN mirrors, BlockServer, P2P, and `warm` require zero protocol changes.
- **0-byte sentinel reuse**: when packing a batch containing empty files (`size == 0`) alongside non-empty packed blocks, writers MAY reference one of the batch's existing packed block hashes with `"<PACK_HASH>,0"` (`offset == 0`) instead of emitting an extra `block_size` sentinel block.
- **Security boundary**: any holder of a block's ciphertext and the shared decryption key can decrypt every slice contained inside that shared physical block. Never mix fragments encrypted with different passwords, user keys, or tenant domains into the same block. Before sharing a single previously-packed file via an external link (`aran://`) to a recipient who must not see neighboring packed files, re-encrypt ("unpack") that file into dedicated blocks with its own fresh key.

---

## 6. Edge cases & invariants

- **Empty file** (`size == 0`): All five SDKs (Go, Rust, Android, Python, and JS/TS) emit the canonical single zero-data sentinel block `["<HASH>,0"]` with `size: 0` (and in packed batches may reference any existing valid batch block hash with `,0`). Readers accept a single-entry `["<HASH>,0"]` with `size == 0` (`offset == 0`) as a valid 0-byte file, and reject multi-block entries containing `data_size == 0` as well as empty `block_list: []`.
- **ML-KEM constant-time note**: Go (`crypto/mlkem`) and Android (BouncyCastle FIPS 203) use vetted native/library backends. The zero-dependency pure-Rust, pure-Python, and pure-JS ML-KEM modules in `aran-core` are portable reference implementations without constant-time execution guarantees; for multi-tenant servers repeatedly decapsulating with a long-lived seed, use a vetted constant-time backend.
- **Exact multiple of `block_size`**: no short final block; every `data_size == block_size`; no random fill is needed. PKCS#7 SM4 still adds a full padding block, and RSA still applies randomized PKCS#1 v1.5 encoding.
- **`size` vs Σ`data_size`**: they are equal for files written by the reference engine. Readers that see an explicit `size` SHOULD honor it; otherwise fall back to the sum.
- **Uppercase hashes**: hashes are compared case-insensitively on fetch but written uppercase. Emit uppercase to match existing pools and avoid duplicate blocks under different casings.
- **Determinism**: with a fixed key/method/block_size and the same cipher framing, *full* `AES`, `AES-GCM-DET`, `BLOWFISH`, `SM4`, and `NONE` blocks are deterministic (same plaintext ⇒ same ciphertext ⇒ same hash), enabling cross-file dedup. Random-filled tails, all `AES-GCM` blocks, and all `RSA` encryptions are non-deterministic. SM4 raw vs PKCS#7 framing produces different ciphertext lengths (§4.5).

---

## 7. Interop conformance

A conformant implementation MUST, for `method = "AES"` and any given key:

1. Produce ciphertext blocks byte-identical to the reference engine ([`python-sdk/aran_core/engine.py`](../python-sdk/aran_core/engine.py)) for the same plaintext + `block_size` + key on **full** blocks (the padded tail differs only in its random suffix, which is sliced off on read).
2. Name blocks by the uppercase SHA-1 hex of the ciphertext.
3. Write/parse the manifest schema in §2, treating `key` / `key_wrap` (§2.5) as optional: when present, honour the effective-key precedence and reproduce the PBKDF2-SHA256 / ML-KEM AES-256-GCM wrap byte-for-byte (verify against [`canonical-vectors.json`](canonical-vectors.json)); when absent, resolve to the default key.
4. Reconstruct the exact original plaintext via §5.2.

Existing implementations to cross-check against (shared fixture: [`canonical-vectors.json`](canonical-vectors.json)):

| Impl | Location | Notes |
|------|----------|-------|
| Go | [`aran/`](../aran/) | Read + write, all 7 ciphers (`AES`, `AES-GCM`, `AES-GCM-DET`, `BLOWFISH`, `SM4` dual-frame, `RSA`, `NONE`), stdlib `crypto/mlkem` |
| Rust | [`rust-sdk/`](../rust-sdk/) | Async read + write, all 7 ciphers (SM4 dual-frame), password & pure-Rust ML-KEM `key_wrap`, disk LRU, UDP P2P |
| Android native (Kotlin) | [`android-sdk/`](../android-sdk/) | Read + write, all 7 methods (AES/GCM defaults, explicit non-AES read policy), BouncyCastle FIPS 203 ML-KEM, SM4 dual-frame |
| Python (reference) | [`python-sdk/aran_core/engine.py`](../python-sdk/aran_core/engine.py) | Read + write, all 7 ciphers (SM4 dual-frame), pure-Python ML-KEM, UDP P2P |
| JavaScript / TypeScript | [`js-sdk/`](../js-sdk/) | Zero-dependency Node 18+ & browser ESM/CJS (`AES`, `AES-GCM`, `AES-GCM-DET`, `NONE`), password & pure-JS ML-KEM `key_wrap` |

Test vectors: [`canonical-vectors.json`](canonical-vectors.json) and [`js-sdk/test/aes.test.mjs`](../js-sdk/test/aes.test.mjs) check the AES, `AES-GCM-DET`, PBKDF2 `key_wrap`, and ML-KEM known-answer vectors across all five SDK test suites (`go test ./...`, `cargo test`, `./gradlew :aran:testDebugUnitTest`, `pytest -v`, and `npm test`).

---

## 8. Security model

The format supports two distinct security tiers:

1. **Legacy tier (`AES`, `BLOWFISH`, `SM4`, `RSA`, `NONE`)** — *encryption at rest + dedup*, not end-to-end confidentiality:
   - Default key/IV (`Yes,We_Loving_U.`) and the sample 512-bit RSA keypair are **hardcoded placeholders**.
   - `AES` (AES-256-CBC with a **fixed IV** and repeated-key derivation) leaks equality of identical leading plaintext blocks and has **no authentication** (no MAC/AEAD); integrity rests only on the SHA-1 content address.
   - `BLOWFISH` and `SM4` use **ECB**; `RSA` is classical PKCS#1 v1.5 and vulnerable to quantum (Shor's) attacks.

2. **Authenticated / Post-Quantum tier (`AES-GCM` / `AES-GCM-DET` + ML-KEM `key_wrap`)**:
   - Generate a fresh random 32-byte block key `K` per file (or per trust domain for `AES-GCM-DET` dedup). Never rely on the public default key.
   - `AES-GCM` uses HKDF-SHA256 key derivation and a fresh 96-bit random nonce per block with 128-bit GCM authentication (256-bit symmetric key gives ~128-bit post-quantum security against Grover's algorithm).
   - `AES-GCM-DET` preserves block-level deduplication for full blocks with 128-bit GCM authentication, at the known cost of leaking whether two full blocks under the same key have identical plaintext.
   - `ml-kem-768` / `ml-kem-1024` `key_wrap` (NIST FIPS 203) protects the block key `K` against harvest-now-decrypt-later quantum adversaries using HKDF-SHA256 + AES-256-GCM. Keep reusable ML-KEM private seeds out of URL query strings and use hardened native backends (Go `crypto/mlkem` / BouncyCastle) for shared server-side decapsulation; the JS edge Worker disables ML-KEM decapsulation by default.
   - Note: HTTP/edge serving layers decrypt where they run (server or CDN edge), so those tiers see plaintext and the decryption secret. Content addressing remains SHA-1 for pool compatibility, though `AES-GCM` / `AES-GCM-DET` verify each block's 128-bit GCM authentication tag independently of SHA-1.
