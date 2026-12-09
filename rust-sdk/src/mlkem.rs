//! Pure-Rust NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 implementation.
//!
//! Interoperates byte-for-byte with Go 1.24+ stdlib `crypto/mlkem`,
//! Python `aran_core.mlkem`, JS `AranCore`, and Android `AranMlKem`
//! using the 64-byte FIPS 203 seed (`d || z`) and raw FIPS 203 encapsulation keys.
//!
//! Security note: this reference implementation uses straightforward arithmetic and
//! is not formally verified constant-time against local side-channel attackers on
//! shared multi-tenant hosts; use a vetted constant-time backend for high-throughput
//! multi-tenant decapsulation servers with reusable seeds.

use anyhow::{bail, ensure, Result};
use ring::rand::{SecureRandom, SystemRandom};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Sha3_256, Sha3_512, Shake128, Shake256,
};

const Q: i32 = 3329;
const N: usize = 256;
pub const SEED_SIZE: usize = 64;
pub const SHARED_KEY_SIZE: usize = 32;
const INV_128_MOD_Q: i32 = 3303; // 128^-1 mod 3329

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemAlgorithm {
    MlKem768,
    MlKem1024,
}

impl MlKemAlgorithm {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "ml-kem-768" => Ok(Self::MlKem768),
            "ml-kem-1024" => Ok(Self::MlKem1024),
            other => bail!(
                "unsupported ML-KEM parameter set {other:?} (expected ml-kem-768 or ml-kem-1024)"
            ),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlKem768 => "ml-kem-768",
            Self::MlKem1024 => "ml-kem-1024",
        }
    }

    const fn k(self) -> usize {
        match self {
            Self::MlKem768 => 3,
            Self::MlKem1024 => 4,
        }
    }

    const fn du(self) -> usize {
        match self {
            Self::MlKem768 => 10,
            Self::MlKem1024 => 11,
        }
    }

    const fn dv(self) -> usize {
        match self {
            Self::MlKem768 => 4,
            Self::MlKem1024 => 5,
        }
    }

    pub const fn ek_size(self) -> usize {
        384 * self.k() + 32
    }

    pub const fn ct_size(self) -> usize {
        32 * (self.du() * self.k() + self.dv())
    }
}

type Poly = [i32; N];

const fn bitrev7(mut x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 7 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r
}

const fn mod_pow(mut base: i64, mut exp: usize, modulus: i64) -> i32 {
    let mut res = 1i64;
    base %= modulus;
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * base) % modulus;
        }
        base = (base * base) % modulus;
        exp >>= 1;
    }
    res as i32
}

const fn build_zetas() -> [i32; 128] {
    let mut out = [0i32; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = mod_pow(17, bitrev7(i), Q as i64);
        i += 1;
    }
    out
}

const fn build_gammas() -> [i32; 128] {
    let mut out = [0i32; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = mod_pow(17, 2 * bitrev7(i) + 1, Q as i64);
        i += 1;
    }
    out
}

const ZETAS: [i32; 128] = build_zetas();
const GAMMAS: [i32; 128] = build_gammas();

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, data);
    h.finalize().into()
}

fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    Digest::update(&mut h, data);
    h.finalize().into()
}

fn shake256_vec(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    Update::update(&mut h, data);
    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    out
}

fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut h = Shake128::default();
    Update::update(&mut h, rho);
    Update::update(&mut h, &[j, i]);
    let mut xof = h.finalize_xof();
    let mut out = [0i32; N];
    let mut count = 0usize;
    let mut buf = [0u8; 3];
    while count < N {
        xof.read(&mut buf);
        let d1 = (buf[0] as i32) | (((buf[1] & 0x0F) as i32) << 8);
        let d2 = ((buf[1] >> 4) as i32) | ((buf[2] as i32) << 4);
        if d1 < Q {
            out[count] = d1;
            count += 1;
            if count == N {
                break;
            }
        }
        if d2 < Q {
            out[count] = d2;
            count += 1;
        }
    }
    out
}

fn sample_poly_cbd2(buf: &[u8]) -> Poly {
    // Both ML-KEM-768 and ML-KEM-1024 use eta1 = eta2 = 2.
    let mut out = [0i32; N];
    for i in 0..(N / 2) {
        let b = buf[i];
        let a0 = (b & 1) as i32 + ((b >> 1) & 1) as i32;
        let b0 = ((b >> 2) & 1) as i32 + ((b >> 3) & 1) as i32;
        let a1 = ((b >> 4) & 1) as i32 + ((b >> 5) & 1) as i32;
        let b1 = ((b >> 6) & 1) as i32 + ((b >> 7) & 1) as i32;
        out[2 * i] = (a0 - b0).rem_euclid(Q);
        out[2 * i + 1] = (a1 - b1).rem_euclid(Q);
    }
    out
}

fn prf_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(sigma);
    input[32] = nonce;
    let buf = shake256_vec(&input, 128); // 64 * eta(=2)
    sample_poly_cbd2(&buf)
}

fn ntt(f: &Poly) -> Poly {
    let mut a = *f;
    let mut i = 1usize;
    let mut length = 128usize;
    while length >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..(start + length) {
                let t = (zeta * a[j + length]).rem_euclid(Q);
                a[j + length] = (a[j] - t).rem_euclid(Q);
                a[j] = (a[j] + t).rem_euclid(Q);
            }
            start += 2 * length;
        }
        length >>= 1;
    }
    a
}

fn ntt_inv(f: &Poly) -> Poly {
    let mut a = *f;
    let mut i = 127usize;
    let mut length = 2usize;
    while length <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i = i.saturating_sub(1);
            for j in start..(start + length) {
                let t = a[j];
                a[j] = (t + a[j + length]).rem_euclid(Q);
                a[j + length] = (zeta * (a[j + length] - t)).rem_euclid(Q);
            }
            start += 2 * length;
        }
        length <<= 1;
    }
    for coeff in &mut a {
        *coeff = (*coeff * INV_128_MOD_Q).rem_euclid(Q);
    }
    a
}

fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0i32; N];
    let q = Q as i64;
    for i in 0..128 {
        let a0 = f[2 * i] as i64;
        let a1 = f[2 * i + 1] as i64;
        let b0 = g[2 * i] as i64;
        let b1 = g[2 * i + 1] as i64;
        let gamma = GAMMAS[i] as i64;
        h[2 * i] = (a0 * b0 + (a1 * b1 % q) * gamma).rem_euclid(q) as i32;
        h[2 * i + 1] = (a0 * b1 + a1 * b0).rem_euclid(q) as i32;
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = (a[i] + b[i]).rem_euclid(Q);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = (a[i] - b[i]).rem_euclid(Q);
    }
    out
}

fn byte_encode(f: &Poly, d: usize) -> Vec<u8> {
    let mut out = vec![0u8; 32 * d];
    let mut bit_pos = 0usize;
    for &coeff in f {
        let mut val = coeff as u32;
        for _ in 0..d {
            if (val & 1) != 0 {
                out[bit_pos >> 3] |= 1u8 << (bit_pos & 7);
            }
            val >>= 1;
            bit_pos += 1;
        }
    }
    out
}

fn byte_decode(b: &[u8], d: usize) -> Poly {
    let m = if d < 12 { 1i32 << d } else { Q };
    let mut out = [0i32; N];
    let mut bit_pos = 0usize;
    for slot in &mut out {
        let mut val = 0i32;
        for bit in 0..d {
            if ((b[bit_pos >> 3] >> (bit_pos & 7)) & 1) != 0 {
                val |= 1 << bit;
            }
            bit_pos += 1;
        }
        *slot = val.rem_euclid(m);
    }
    out
}

fn byte_decode_12_strict(b: &[u8]) -> Result<Poly> {
    ensure!(b.len() == 384, "invalid 12-bit encoded polynomial length");
    let mut out = [0i32; N];
    for i in 0..128 {
        let b0 = b[3 * i] as i32;
        let b1 = b[3 * i + 1] as i32;
        let b2 = b[3 * i + 2] as i32;
        let c0 = b0 | ((b1 & 0x0F) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        ensure!(c0 < Q && c1 < Q, "non-canonical ML-KEM encapsulation key coefficient");
        out[2 * i] = c0;
        out[2 * i + 1] = c1;
    }
    Ok(out)
}

fn compress_poly(f: &Poly, d: usize) -> Poly {
    let mask = (1i64 << d) - 1;
    let half = (Q as i64) >> 1;
    let mut out = [0i32; N];
    for i in 0..N {
        let x = f[i].rem_euclid(Q) as i64;
        out[i] = ((((x << d) + half) / (Q as i64)) & mask) as i32;
    }
    out
}

fn decompress_poly(f: &Poly, d: usize) -> Poly {
    let half = 1i64 << (d - 1);
    let mut out = [0i32; N];
    for i in 0..N {
        let y = f[i] as i64;
        out[i] = (((y * (Q as i64)) + half) >> d) as i32;
    }
    out
}

fn kpke_keygen(d: &[u8; 32], alg: MlKemAlgorithm) -> (Vec<u8>, Vec<u8>) {
    let k = alg.k();
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(d);
    input[32] = k as u8;
    let expanded = sha3_512(&input);
    let rho: [u8; 32] = expanded[..32].try_into().unwrap();
    let sigma: [u8; 32] = expanded[32..].try_into().unwrap();

    let a_hat: Vec<Vec<Poly>> = (0..k)
        .map(|i| (0..k).map(|j| sample_ntt(&rho, j as u8, i as u8)).collect())
        .collect();

    let mut nonce = 0u8;
    let mut s_hat = Vec::with_capacity(k);
    for _ in 0..k {
        let s = prf_cbd2(&sigma, nonce);
        nonce += 1;
        s_hat.push(ntt(&s));
    }
    let mut e_hat = Vec::with_capacity(k);
    for _ in 0..k {
        let e = prf_cbd2(&sigma, nonce);
        nonce += 1;
        e_hat.push(ntt(&e));
    }

    let mut ek_pke = Vec::with_capacity(alg.ek_size());
    for i in 0..k {
        let mut acc = e_hat[i];
        for j in 0..k {
            acc = poly_add(&acc, &multiply_ntts(&a_hat[i][j], &s_hat[j]));
        }
        ek_pke.extend_from_slice(&byte_encode(&acc, 12));
    }
    ek_pke.extend_from_slice(&rho);

    let mut dk_pke = Vec::with_capacity(384 * k);
    for poly in &s_hat {
        dk_pke.extend_from_slice(&byte_encode(poly, 12));
    }
    (ek_pke, dk_pke)
}

fn kpke_encrypt(ek_pke: &[u8], m: &[u8; 32], r: &[u8; 32], alg: MlKemAlgorithm) -> Result<Vec<u8>> {
    let k = alg.k();
    ensure!(
        ek_pke.len() == alg.ek_size(),
        "invalid {} encapsulation key length {} (expected {})",
        alg.as_str(),
        ek_pke.len(),
        alg.ek_size()
    );
    let mut t_hat = Vec::with_capacity(k);
    for i in 0..k {
        t_hat.push(byte_decode_12_strict(&ek_pke[384 * i..384 * (i + 1)])?);
    }
    let rho: [u8; 32] = ek_pke[384 * k..].try_into().unwrap();

    let a_hat: Vec<Vec<Poly>> = (0..k)
        .map(|i| (0..k).map(|j| sample_ntt(&rho, j as u8, i as u8)).collect())
        .collect();

    let mut nonce = 0u8;
    let mut y_hat = Vec::with_capacity(k);
    for _ in 0..k {
        let y = prf_cbd2(r, nonce);
        nonce += 1;
        y_hat.push(ntt(&y));
    }
    let mut e1 = Vec::with_capacity(k);
    for _ in 0..k {
        e1.push(prf_cbd2(r, nonce));
        nonce += 1;
    }
    let e2 = prf_cbd2(r, nonce);

    let mut c1 = Vec::with_capacity(32 * alg.du() * k);
    for i in 0..k {
        let mut acc = [0i32; N];
        for j in 0..k {
            acc = poly_add(&acc, &multiply_ntts(&a_hat[j][i], &y_hat[j]));
        }
        let u_i = poly_add(&ntt_inv(&acc), &e1[i]);
        c1.extend_from_slice(&byte_encode(&compress_poly(&u_i, alg.du()), alg.du()));
    }

    let mut dot = [0i32; N];
    for i in 0..k {
        dot = poly_add(&dot, &multiply_ntts(&t_hat[i], &y_hat[i]));
    }
    let mu = decompress_poly(&byte_decode(m, 1), 1);
    let v = poly_add(&poly_add(&ntt_inv(&dot), &e2), &mu);
    let c2 = byte_encode(&compress_poly(&v, alg.dv()), alg.dv());

    let mut ct = Vec::with_capacity(c1.len() + c2.len());
    ct.extend_from_slice(&c1);
    ct.extend_from_slice(&c2);
    Ok(ct)
}

fn kpke_decrypt(dk_pke: &[u8], ct: &[u8], alg: MlKemAlgorithm) -> [u8; 32] {
    let k = alg.k();
    let c1_len = 32 * alg.du() * k;
    let c1 = &ct[..c1_len];
    let c2 = &ct[c1_len..];

    let mut u_hat = Vec::with_capacity(k);
    let step = 32 * alg.du();
    for i in 0..k {
        let u_i = decompress_poly(&byte_decode(&c1[step * i..step * (i + 1)], alg.du()), alg.du());
        u_hat.push(ntt(&u_i));
    }
    let v = decompress_poly(&byte_decode(c2, alg.dv()), alg.dv());

    let mut dot = [0i32; N];
    for i in 0..k {
        let s_i = byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12);
        dot = poly_add(&dot, &multiply_ntts(&s_i, &u_hat[i]));
    }
    let w = poly_sub(&v, &ntt_inv(&dot));
    let m = byte_encode(&compress_poly(&w, 1), 1);
    m.try_into().unwrap()
}

/// Deterministically derives an ML-KEM keypair `(ek, dk_seed)` from a 64-byte FIPS 203 seed (`d || z`).
pub fn keygen_from_seed(seed: &[u8], alg: MlKemAlgorithm) -> Result<(Vec<u8>, [u8; SEED_SIZE])> {
    ensure!(
        seed.len() == SEED_SIZE,
        "ML-KEM seed must be {SEED_SIZE} bytes, got {}",
        seed.len()
    );
    let d: [u8; 32] = seed[..32].try_into().unwrap();
    let (ek, _dk_pke) = kpke_keygen(&d, alg);
    let mut dk_seed = [0u8; SEED_SIZE];
    dk_seed.copy_from_slice(seed);
    Ok((ek, dk_seed))
}

/// Generates a fresh ML-KEM keypair `(ek, dk_seed)` using OS CSPRNG.
pub fn generate_keypair(alg: MlKemAlgorithm) -> Result<(Vec<u8>, [u8; SEED_SIZE])> {
    let rng = SystemRandom::new();
    let mut seed = [0u8; SEED_SIZE];
    rng.fill(&mut seed)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed generating ML-KEM seed"))?;
    keygen_from_seed(&seed, alg)
}

pub(crate) fn encapsulate_with_m(
    ek: &[u8],
    alg: MlKemAlgorithm,
    m: &[u8; 32],
) -> Result<(Vec<u8>, [u8; SHARED_KEY_SIZE])> {
    ensure!(
        ek.len() == alg.ek_size(),
        "invalid {} encapsulation key length {} (expected {})",
        alg.as_str(),
        ek.len(),
        alg.ek_size()
    );
    let h_ek = sha3_256(ek);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..].copy_from_slice(&h_ek);
    let kr = sha3_512(&g_in);
    let k_shared: [u8; 32] = kr[..32].try_into().unwrap();
    let r: [u8; 32] = kr[32..].try_into().unwrap();
    let ct = kpke_encrypt(ek, m, &r, alg)?;
    Ok((ct, k_shared))
}

/// Encapsulates a 32-byte shared secret under `ek`, returning `(ciphertext, shared_secret)`.
pub fn encapsulate(ek: &[u8], alg: MlKemAlgorithm) -> Result<(Vec<u8>, [u8; SHARED_KEY_SIZE])> {
    let rng = SystemRandom::new();
    let mut m = [0u8; 32];
    rng.fill(&mut m)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed generating ML-KEM message"))?;
    encapsulate_with_m(ek, alg, &m)
}

/// Constant-time byte slice equality check.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Decapsulates a 32-byte shared secret using the 64-byte FIPS 203 seed (`d || z`).
pub fn decapsulate(
    dk_seed: &[u8],
    ct: &[u8],
    alg: MlKemAlgorithm,
) -> Result<[u8; SHARED_KEY_SIZE]> {
    ensure!(
        dk_seed.len() == SEED_SIZE,
        "ML-KEM decapsulation seed must be {SEED_SIZE} bytes, got {}",
        dk_seed.len()
    );
    ensure!(
        ct.len() == alg.ct_size(),
        "invalid {} ciphertext length {} (expected {})",
        alg.as_str(),
        ct.len(),
        alg.ct_size()
    );
    let d: [u8; 32] = dk_seed[..32].try_into().unwrap();
    let z: [u8; 32] = dk_seed[32..].try_into().unwrap();
    let (ek, dk_pke) = kpke_keygen(&d, alg);
    let h_ek = sha3_256(&ek);

    let m_prime = kpke_decrypt(&dk_pke, ct, alg);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..].copy_from_slice(&h_ek);
    let kr = sha3_512(&g_in);
    let k_prime: [u8; 32] = kr[..32].try_into().unwrap();
    let r_prime: [u8; 32] = kr[32..].try_into().unwrap();

    let mut j_in = Vec::with_capacity(32 + ct.len());
    j_in.extend_from_slice(&z);
    j_in.extend_from_slice(ct);
    let k_bar: [u8; 32] = shake256_vec(&j_in, 32).try_into().unwrap();

    let ct_prime = kpke_encrypt(&ek, &m_prime, &r_prime, alg)?;
    let mask = if ct_eq(ct, &ct_prime) { 0xFFu8 } else { 0x00u8 };
    let mut out = [0u8; SHARED_KEY_SIZE];
    for i in 0..SHARED_KEY_SIZE {
        out[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
    }
    Ok(out)
}
