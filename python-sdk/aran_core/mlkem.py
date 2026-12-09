"""Pure-Python NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 implementation.

Zero third-party dependencies (uses Python stdlib hashlib SHA3/SHAKE, hmac, os).
Interoperates byte-for-byte with Go 1.24+ stdlib ``crypto/mlkem`` and
BouncyCastle 1.79+ FIPS 203 ML-KEM using the 64-byte FIPS 203 seed (d || z)
for decapsulation keys and raw FIPS 203 encapsulation keys.

Security note: Python's interpreter arithmetic and conditional branches are not
constant-time. This module is suitable for client-side / offline decapsulation
and cross-SDK testing; for high-value multi-tenant servers repeatedly
decapsulating with a long-lived seed, prefer a vetted native constant-time
backend (e.g. Go stdlib ``crypto/mlkem`` or liboqs).
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

Q = 3329
N = 256
SEED_SIZE = 64
SHARED_KEY_SIZE = 32
INV_128_MOD_Q = 3303  # 128^-1 mod 3329


@dataclass(frozen=True)
class MLKEMParams:
    name: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int

    @property
    def ek_size(self) -> int:
        return 384 * self.k + 32

    @property
    def dk_size(self) -> int:
        return 768 * self.k + 96

    @property
    def ct_size(self) -> int:
        return 32 * (self.du * self.k + self.dv)


ML_KEM_768 = MLKEMParams(name="ml-kem-768", k=3, eta1=2, eta2=2, du=10, dv=4)
ML_KEM_1024 = MLKEMParams(name="ml-kem-1024", k=4, eta1=2, eta2=2, du=11, dv=5)

PARAMS_BY_NAME: dict[str, MLKEMParams] = {
    "ml-kem-768": ML_KEM_768,
    "ml-kem-1024": ML_KEM_1024,
}


def get_params(kem: str) -> MLKEMParams:
    if not isinstance(kem, str):
        raise ValueError(f"unsupported ML-KEM parameter set: {kem!r}")
    p = PARAMS_BY_NAME.get(kem.lower())
    if p is None:
        raise ValueError(f"unsupported ML-KEM parameter set: {kem!r} (expected ml-kem-768 or ml-kem-1024)")
    return p


def _bitrev7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


_ZETAS = tuple(pow(17, _bitrev7(i), Q) for i in range(128))
_GAMMAS = tuple(pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128))


def _sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _sha3_512(data: bytes) -> bytes:
    return hashlib.sha3_512(data).digest()


def _shake256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)


def _sample_ntt(rho: bytes, j: int, i: int) -> list[int]:
    """FIPS 203 Algorithm 7: SampleNTT(rho || j || i)."""
    # 840 bytes gives 560 12-bit candidates; expected acceptance is 3329/4096 ~= 81.3%,
    # so 560 candidates yields ~455 accepted coefficients (probability <256 is <10^-30).
    # We still expand via SHAKE128 if ever exhausted.
    stream_len = 840
    seed = rho + bytes((j, i))
    buf = hashlib.shake_128(seed).digest(stream_len)
    pos = 0
    out: list[int] = []
    while len(out) < N:
        if pos + 3 > len(buf):
            stream_len *= 2
            buf = hashlib.shake_128(seed).digest(stream_len)
        b0 = buf[pos]
        b1 = buf[pos + 1]
        b2 = buf[pos + 2]
        pos += 3
        d1 = b0 | ((b1 & 0x0F) << 8)
        d2 = (b1 >> 4) | (b2 << 4)
        if d1 < Q:
            out.append(d1)
            if len(out) == N:
                break
        if d2 < Q:
            out.append(d2)
    return out


def _sample_poly_cbd(buf: bytes, eta: int) -> list[int]:
    """FIPS 203 Algorithm 8: SamplePolyCBD_eta(B). Supports eta in (2, 3)."""
    out = [0] * N
    if eta == 2:
        for i in range(N // 2):
            byte = buf[i]
            a0 = (byte & 1) + ((byte >> 1) & 1)
            b0 = ((byte >> 2) & 1) + ((byte >> 3) & 1)
            a1 = ((byte >> 4) & 1) + ((byte >> 5) & 1)
            b1 = ((byte >> 6) & 1) + ((byte >> 7) & 1)
            out[2 * i] = (a0 - b0) % Q
            out[2 * i + 1] = (a1 - b1) % Q
        return out
    # General fallback for completeness
    bits = []
    for byte in buf:
        for bit in range(8):
            bits.append((byte >> bit) & 1)
    for i in range(N):
        base = 2 * eta * i
        x = sum(bits[base : base + eta])
        y = sum(bits[base + eta : base + 2 * eta])
        out[i] = (x - y) % Q
    return out


def _ntt(poly: list[int]) -> list[int]:
    """FIPS 203 Algorithm 9: NTT."""
    f = list(poly)
    i = 1
    length = 128
    while length >= 2:
        start = 0
        while start < N:
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
            start += 2 * length
        length >>= 1
    return f


def _inv_ntt(poly: list[int]) -> list[int]:
    """FIPS 203 Algorithm 10: NTT^-1."""
    f = list(poly)
    i = 127
    length = 2
    while length <= 128:
        start = 0
        while start < N:
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
            start += 2 * length
        length <<= 1
    return [(c * INV_128_MOD_Q) % Q for c in f]


def _multiply_ntts(f: list[int], g: list[int]) -> list[int]:
    """FIPS 203 Algorithm 11 & 12: MultiplyNTTs."""
    h = [0] * N
    for i in range(128):
        idx = 2 * i
        a0, a1 = f[idx], f[idx + 1]
        b0, b1 = g[idx], g[idx + 1]
        gamma = _GAMMAS[i]
        h[idx] = (a0 * b0 + a1 * b1 * gamma) % Q
        h[idx + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _mat_vec_mul(mat: list[list[list[int]]], vec: list[list[int]], k: int) -> list[list[int]]:
    out = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            prod = _multiply_ntts(mat[i][j], vec[j])
            acc = [(x + y) % Q for x, y in zip(acc, prod)]
        out.append(acc)
    return out


def _vec_dot(a: list[list[int]], b: list[list[int]], k: int) -> list[int]:
    acc = [0] * N
    for i in range(k):
        prod = _multiply_ntts(a[i], b[i])
        acc = [(x + y) % Q for x, y in zip(acc, prod)]
    return acc


def _compress(poly: list[int], d: int) -> list[int]:
    """FIPS 203 §4.2.1: Compress_d(x) = round((2^d / q) * x) mod 2^d."""
    mask = (1 << d) - 1
    shift = d + 1
    two_q = 2 * Q
    return [(((x << shift) + Q) // two_q) & mask for x in poly]


def _decompress(poly: list[int], d: int) -> list[int]:
    """FIPS 203 §4.2.1: Decompress_d(y) = round((q / 2^d) * y)."""
    half = 1 << (d - 1)
    return [((y * Q) + half) >> d for y in poly]


def _byte_encode(poly: list[int], d: int) -> bytes:
    """FIPS 203 Algorithm 5: ByteEncode_d."""
    out = bytearray(32 * d)
    bit_buf = 0
    bit_count = 0
    out_pos = 0
    mask = (1 << d) - 1
    for c in poly:
        bit_buf |= (c & mask) << bit_count
        bit_count += d
        while bit_count >= 8:
            out[out_pos] = bit_buf & 0xFF
            out_pos += 1
            bit_buf >>= 8
            bit_count -= 8
    return bytes(out)


def _byte_decode(data: bytes, d: int) -> list[int]:
    """FIPS 203 Algorithm 6: ByteDecode_d."""
    if len(data) != 32 * d:
        raise ValueError(f"expected {32 * d} bytes for ByteDecode_{d}, got {len(data)}")
    m = Q if d == 12 else (1 << d)
    mask = (1 << d) - 1
    out = [0] * N
    bit_buf = 0
    bit_count = 0
    in_pos = 0
    for i in range(N):
        while bit_count < d:
            bit_buf |= data[in_pos] << bit_count
            in_pos += 1
            bit_count += 8
        out[i] = (bit_buf & mask) % m
        bit_buf >>= d
        bit_count -= d
    return out


def _validate_ek_modulus(ek_polys: bytes, k: int) -> None:
    """FIPS 203 §7.2 Encapsulation key modulus check: every 12-bit coeff < q."""
    if len(ek_polys) != 384 * k:
        raise ValueError(f"invalid encapsulation key length")
    for off in range(0, len(ek_polys), 3):
        b0 = ek_polys[off]
        b1 = ek_polys[off + 1]
        b2 = ek_polys[off + 2]
        c0 = b0 | ((b1 & 0x0F) << 8)
        c1 = (b1 >> 4) | (b2 << 4)
        if c0 >= Q or c1 >= Q:
            raise ValueError("invalid ML-KEM encapsulation key (coefficient >= q)")


def _kpke_keygen(params: MLKEMParams, d: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13: K-PKE.KeyGen(d)."""
    k = params.k
    g = _sha3_512(d + bytes((k,)))
    rho, sigma = g[:32], g[32:]
    a_hat = [[_sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]
    nonce = 0
    s = []
    for _ in range(k):
        s.append(_sample_poly_cbd(_shake256(sigma + bytes((nonce,)), 64 * params.eta1), params.eta1))
        nonce += 1
    e = []
    for _ in range(k):
        e.append(_sample_poly_cbd(_shake256(sigma + bytes((nonce,)), 64 * params.eta1), params.eta1))
        nonce += 1
    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]
    a_s = _mat_vec_mul(a_hat, s_hat, k)
    t_hat = [_poly_add(a_s[i], e_hat[i]) for i in range(k)]
    ek_pke = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(p, 12) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(params: MLKEMParams, ek_pke: bytes, m: bytes, r: bytes) -> bytes:
    """FIPS 203 Algorithm 14: K-PKE.Encrypt(ek_PKE, m, r)."""
    k = params.k
    t_hat = [_byte_decode(ek_pke[384 * i : 384 * (i + 1)], 12) for i in range(k)]
    rho = ek_pke[384 * k : 384 * k + 32]
    # A^T[i][j] = A[j][i] = SampleNTT(rho || i || j)
    at_hat = [[_sample_ntt(rho, i, j) for j in range(k)] for i in range(k)]
    nonce = 0
    y = []
    for _ in range(k):
        y.append(_sample_poly_cbd(_shake256(r + bytes((nonce,)), 64 * params.eta1), params.eta1))
        nonce += 1
    e1 = []
    for _ in range(k):
        e1.append(_sample_poly_cbd(_shake256(r + bytes((nonce,)), 64 * params.eta2), params.eta2))
        nonce += 1
    e2 = _sample_poly_cbd(_shake256(r + bytes((nonce,)), 64 * params.eta2), params.eta2)
    y_hat = [_ntt(p) for p in y]
    at_y = _mat_vec_mul(at_hat, y_hat, k)
    u = [_poly_add(_inv_ntt(at_y[i]), e1[i]) for i in range(k)]
    mu = _decompress(_byte_decode(m, 1), 1)
    v = _poly_add(_poly_add(_inv_ntt(_vec_dot(t_hat, y_hat, k)), e2), mu)
    c1 = b"".join(_byte_encode(_compress(p, params.du), params.du) for p in u)
    c2 = _byte_encode(_compress(v, params.dv), params.dv)
    return c1 + c2


def _kpke_decrypt(params: MLKEMParams, dk_pke: bytes, ct: bytes) -> bytes:
    """FIPS 203 Algorithm 15: K-PKE.Decrypt(dk_PKE, c)."""
    k = params.k
    c1_len = 32 * params.du * k
    c1 = ct[:c1_len]
    c2 = ct[c1_len:]
    u = [
        _decompress(_byte_decode(c1[32 * params.du * i : 32 * params.du * (i + 1)], params.du), params.du)
        for i in range(k)
    ]
    v = _decompress(_byte_decode(c2, params.dv), params.dv)
    s_hat = [_byte_decode(dk_pke[384 * i : 384 * (i + 1)], 12) for i in range(k)]
    u_hat = [_ntt(p) for p in u]
    w = _poly_sub(v, _inv_ntt(_vec_dot(s_hat, u_hat, k)))
    return _byte_encode(_compress(w, 1), 1)


def keygen_from_seed(seed: bytes, kem: str = "ml-kem-768") -> tuple[bytes, bytes]:
    """Derive ``(ek, dk_seed)`` deterministically from a 64-byte FIPS 203 seed.

    Returns ``(encapsulation_key, seed)`` where ``seed`` is the validated 64-byte
    seed (``d || z``).
    """
    params = get_params(kem)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_SIZE:
        raise ValueError(f"ML-KEM decapsulation seed must be {SEED_SIZE} bytes")
    seed_bytes = bytes(seed)
    ek_pke, _ = _kpke_keygen(params, seed_bytes[:32])
    return ek_pke, seed_bytes


def generate_keypair(kem: str = "ml-kem-768") -> tuple[bytes, bytes]:
    """Generate a fresh ML-KEM keypair ``(ek, dk_seed)``.

    ``ek`` is the raw FIPS 203 encapsulation key (1184B for 768, 1568B for 1024).
    ``dk_seed`` is the 64-byte FIPS 203 decapsulation seed (``d || z``).
    """
    seed = os.urandom(SEED_SIZE)
    return keygen_from_seed(seed, kem=kem)


def encaps(ek: bytes, kem: str = "ml-kem-768", _m: bytes | None = None) -> tuple[bytes, bytes]:
    """FIPS 203 ML-KEM.Encaps(ek) -> ``(shared_secret, ciphertext)``.

    ``_m`` is an optional 32-byte randomness override for deterministic test vectors.
    """
    params = get_params(kem)
    if not isinstance(ek, (bytes, bytearray)) or len(ek) != params.ek_size:
        raise ValueError(
            f"invalid {params.name} encapsulation key length: expected {params.ek_size}, got {len(ek) if isinstance(ek, (bytes, bytearray)) else type(ek).__name__}"
        )
    ek_bytes = bytes(ek)
    _validate_ek_modulus(ek_bytes[: 384 * params.k], params.k)
    if _m is None:
        m = os.urandom(32)
    else:
        if not isinstance(_m, (bytes, bytearray)) or len(_m) != 32:
            raise ValueError("ML-KEM encaps randomness m must be 32 bytes")
        m = bytes(_m)
    g = _sha3_512(m + _sha3_256(ek_bytes))
    shared_key, r = g[:32], g[32:]
    ct = _kpke_encrypt(params, ek_bytes, m, r)
    return shared_key, ct


def decaps(dk_seed: bytes, ct: bytes, kem: str = "ml-kem-768") -> bytes:
    """FIPS 203 ML-KEM.Decaps(dk, ct) -> ``shared_secret`` (32 bytes).

    ``dk_seed`` is the 64-byte FIPS 203 seed (``d || z``).
    """
    params = get_params(kem)
    if not isinstance(dk_seed, (bytes, bytearray)) or len(dk_seed) != SEED_SIZE:
        raise ValueError(f"invalid {params.name} decapsulation seed length: expected {SEED_SIZE}")
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != params.ct_size:
        raise ValueError(
            f"invalid {params.name} ciphertext length: expected {params.ct_size}, got {len(ct) if isinstance(ct, (bytes, bytearray)) else type(ct).__name__}"
        )
    seed_bytes = bytes(dk_seed)
    ct_bytes = bytes(ct)
    d, z = seed_bytes[:32], seed_bytes[32:]
    ek_pke, dk_pke = _kpke_keygen(params, d)
    h_ek = _sha3_256(ek_pke)
    m_prime = _kpke_decrypt(params, dk_pke, ct_bytes)
    g_prime = _sha3_512(m_prime + h_ek)
    k_prime, r_prime = g_prime[:32], g_prime[32:]
    k_bar = _shake256(z + ct_bytes, SHARED_KEY_SIZE)
    ct_prime = _kpke_encrypt(params, ek_pke, m_prime, r_prime)
    return k_prime if hmac.compare_digest(ct_bytes, ct_prime) else k_bar
