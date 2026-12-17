import json
import hashlib
import hmac
import base64
import logging
import os
import random
import pickle
import sys
import configparser
import re
import secrets
import stat
import tempfile
try:
    from Cryptodome.Cipher import AES
except ImportError:
    from Crypto.Cipher import AES

try:
    import gmssl.sm4 as _gmssl_sm4
except ImportError:
    _gmssl_sm4 = None

try:
    import blowfish as _blowfish
except ImportError:
    _blowfish = None

try:
    import rsa as _rsa
    from rsa.common import byte_size as _rsa_byte_size
except ImportError:
    _rsa = None
    _rsa_byte_size = None

from . import mlkem as aran_mlkem

def _config_candidates():
    """config.ini search locations, highest priority first.

    From source: the file next to this module. Frozen (PyInstaller): this module
    lives in a temporary unpack dir with no config.ini, so look beside the
    executable first, then in the writable app-data dir the mount tool uses.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(sys.executable)
        app_dir = os.path.join(os.environ.get("LOCALAPPDATA", exe_dir), "aranfs")
        return [os.path.join(exe_dir, "config.ini"),
                os.path.join(app_dir, "config.ini")]
    return [os.path.join(here, "config.ini")]


def _load_storage_path(default=None):
    """Resolve the block/manifest storage directory.

    Precedence: the ``FOS_STORAGE_PATH`` environment variable (handy for
    per-deployment overrides, e.g. injected by supervisor), then ``[Storage]
    path`` from the first existing config.ini in :func:`_config_candidates`, then
    ``default`` (``<tempdir>/aran-pool``). Interpolation is disabled so paths
    (backslashes, ``%``) are taken verbatim.
    """
    if default is None:
        default = os.path.join(tempfile.gettempdir(), "aran-pool")
    env = os.environ.get("FOS_STORAGE_PATH")
    if env:
        return env
    config = configparser.ConfigParser(interpolation=None)
    for path in _config_candidates():
        if os.path.exists(path):
            config.read(path)
            break
    return config.get("Storage", "path", fallback=default)


storage_path = _load_storage_path()

logger = logging.getLogger(__name__)


class BlockMissingError(Exception):
    """A referenced block is absent from the block pool.

    Carries the block hash (and, when known, its index in the file) so callers
    can tell *which* block is missing instead of getting a bare TypeError.
    """

    def __init__(self, block_hash: str, block_index=None):
        self.block_hash = block_hash
        self.block_index = block_index
        where = f" (block index {block_index})" if block_index is not None else ""
        super().__init__(f"block {block_hash} missing from block pool{where}")


def validate_block_hash(block_hash):
    """Validate before any source access and normalize the pool filename."""
    if not isinstance(block_hash, str) or not re.fullmatch(r"[0-9A-Fa-f]{40}", block_hash):
        raise ValueError("invalid block hash")
    return block_hash.upper()


def atomic_write(file_path, data):
    """Publish complete bytes atomically, retaining normal file permissions."""
    try:
        mode = stat.S_IMODE(os.stat(file_path).st_mode)
    except FileNotFoundError:
        mode = None
    directory = os.path.dirname(os.path.abspath(file_path))
    tmp_path = None
    fd = None
    try:
        # Let the kernel apply umask; reading it with os.umask would race with
        # other threads creating files. Never open or clean up a colliding name.
        for _ in range(100):
            candidate = os.path.join(directory, ".aran-" + secrets.token_hex(16) + ".tmp")
            try:
                fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_BINARY", 0), 0o666 if mode is None else mode)
            except FileExistsError:
                continue
            tmp_path = candidate
            break
        else:
            raise FileExistsError("could not create unique publication temporary file")
        with os.fdopen(fd, "wb") as f:
            fd = None  # the file object owns the descriptor now
            f.write(data)
            f.flush()
            if mode is not None:
                os.chmod(tmp_path, mode)
            os.fsync(f.fileno())
        os.replace(tmp_path, file_path)
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass


def save_block(data: bytes, file_name: str, storage_path=None):
    """
    Save a block of data to file.
    :param data:bytes data to save
    :param file_name:str name of file
    :param storage_path: optional per-call block pool directory (defaults to module ``storage_path``)
    :return: Boolean
    """
    base_dir = globals()["storage_path"] if storage_path is None else os.fspath(storage_path)
    file_name = validate_block_hash(file_name)
    if hashlib.sha1(data).hexdigest().upper() != file_name:
        raise ValueError("block SHA-1 mismatch")
    os.makedirs(base_dir, exist_ok=True)
    file_path = os.path.join(base_dir, file_name)
    if get_block(file_name, storage_path=base_dir) is not None:
        return True
    atomic_write(file_path, data)
    return True


MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_BLOCK_BYTES = 64 * 1024 * 1024
AES_GCM_OVERHEAD = 28  # 12-byte nonce + 16-byte tag
SM4_PKCS7_OVERHEAD = 16
MAX_CIPHERTEXT_BYTES = MAX_BLOCK_BYTES + AES_GCM_OVERHEAD
MAX_ENTRIES = 200_000
DEFAULT_BLOCK_SIZE = 4 * 1024 * 1024
DEFAULT_KEY = b'Yes,We_Loving_U.'


def get_block(file_name: str, storage_path=None):
    base_dir = globals()["storage_path"] if storage_path is None else os.fspath(storage_path)
    file_name = validate_block_hash(file_name)
    file_path = os.path.join(base_dir, file_name)
    try:
        with open(file_path, "rb") as f:
            st = os.fstat(f.fileno())
            if st.st_size > MAX_CIPHERTEXT_BYTES:
                raise ValueError(
                    f"block {file_name} exceeds maximum allowed size ({st.st_size} > {MAX_CIPHERTEXT_BYTES})"
                )
            data = f.read(MAX_CIPHERTEXT_BYTES + 1)
            if len(data) > MAX_CIPHERTEXT_BYTES:
                raise ValueError(
                    f"block {file_name} exceeds maximum allowed size (> {MAX_CIPHERTEXT_BYTES})"
                )
    except FileNotFoundError:
        return None
    # A mismatch is a miss, not an unlink: this path may already hold a repair.
    return data if hashlib.sha1(data).hexdigest().upper() == file_name else None


AES_GCM_INFO = b"aran-block-aes-gcm-v1"
AES_GCM_DET_ENC_INFO = b"aran-block-aes-gcm-det-enc-v1"
AES_GCM_DET_NONCE_INFO = b"aran-block-aes-gcm-det-nonce-v1"
SUPPORTED_METHODS = ("AES", "AES-GCM", "AES-GCM-DET", "BLOWFISH", "SM4", "RSA", "NONE")


def normalize_method(method) -> str:
    """Validate and normalize a cipher method name to uppercase."""
    if not isinstance(method, str):
        raise ValueError(f"unsupported cipher method: {method!r}")
    norm = method.strip().upper()
    if norm not in SUPPORTED_METHODS:
        raise ValueError(f"unsupported cipher method: {method!r}")
    return norm


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    if not (1 <= length <= 255 * 32):
        raise ValueError(f"invalid HKDF output length: {length}")
    effective_salt = salt if salt else (b"\x00" * 32)
    prk = hmac.new(effective_salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes((counter,)), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def _load_rsa_private_key(key: bytes):
    """Parse a PKCS#1 PEM RSA private key (raises ValueError on public or invalid keys)."""
    if _rsa is None:
        raise ImportError("rsa package is required for RSA method (pip install aran-core[legacy])")
    try:
        return _rsa.PrivateKey.load_pkcs1(key, "PEM")
    except Exception as e:
        raise ValueError(f"invalid RSA private key PEM: {e}") from e


def _load_rsa_public_key(key: bytes):
    """Parse an RSA public key PEM, or derive the public key from an RSA private key PEM."""
    if _rsa is None:
        raise ImportError("rsa package is required for RSA method (pip install aran-core[legacy])")
    for loader in (
        lambda k: _rsa.PublicKey.load_pkcs1(k, "PEM"),
        lambda k: _rsa.PublicKey.load_pkcs1_openssl_pem(k),
    ):
        try:
            return loader(key)
        except Exception:
            pass
    try:
        priv = _rsa.PrivateKey.load_pkcs1(key, "PEM")
        return _rsa.PublicKey(priv.n, priv.e)
    except Exception as e:
        raise ValueError(f"invalid RSA public or private key PEM: {e}") from e


def encrypt_block(data: bytes, method: str, key: bytes, block_size: int):
    """
    加密数据块
    :param data: bytes 格式 数据
    :param method: encrypt method
    :param key: password or cert
    :param block_size: block size
    :return: bytes 格式加密数据
    """
    method = normalize_method(method)
    if isinstance(block_size, bool) or not isinstance(block_size, int) or block_size <= 0 or block_size > MAX_BLOCK_BYTES:
        raise ValueError(f"invalid block_size: {block_size!r}")
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not key:
        key = DEFAULT_KEY
    if not data:
        return data
    if len(data) > block_size:
        raise ValueError(f"plaintext length ({len(data)}) exceeds block_size ({block_size})")
    if len(data) < block_size:
        fill_data = os.urandom(block_size - len(data))
        data += fill_data
    if method == "AES":
        # AES-256-CBC
        if block_size % 16 != 0:
            raise ValueError(f"AES block_size ({block_size}) must be a multiple of 16")
        password = (key * 32)[0:32] if len(key) < 32 else key[0:32]
        aes_crypto = AES.new(password, AES.MODE_CBC, b"Yes,We_Loving_U.")
        return aes_crypto.encrypt(data)
    elif method == "AES-GCM":
        # AES-256-GCM (randomized 12-byte nonce, HKDF-SHA256 derived key)
        k_enc = _hkdf_sha256(key, b"", AES_GCM_INFO, 32)
        nonce = os.urandom(12)
        ciphertext, tag = AES.new(k_enc, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)
        return nonce + ciphertext + tag
    elif method == "AES-GCM-DET":
        # AES-256-GCM (deterministic 12-byte HMAC nonce for dedup, HKDF-SHA256 subkeys)
        k_enc = _hkdf_sha256(key, b"", AES_GCM_DET_ENC_INFO, 32)
        k_nonce = _hkdf_sha256(key, b"", AES_GCM_DET_NONCE_INFO, 32)
        nonce = hmac.new(k_nonce, data, hashlib.sha256).digest()[:12]
        ciphertext, tag = AES.new(k_enc, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)
        return nonce + ciphertext + tag
    elif method == "BLOWFISH":
        # BlowFish ECB
        if block_size % 8 != 0:
            raise ValueError(f"BLOWFISH block_size ({block_size}) must be a multiple of 8")
        if _blowfish is None:
            raise ImportError("blowfish package is required for BLOWFISH method (pip install aran-core[legacy])")
        password = (key * 56)[0:56] if len(key) < 4 else key[0:56]
        blowfish_crypto = _blowfish.Cipher(password, 'big')
        return b"".join(blowfish_crypto.encrypt_ecb(data))
    elif method == "RSA":
        # RSA Any Length
        if _rsa is None:
            raise ImportError("rsa package is required for RSA method (pip install aran-core[legacy])")
        if key == DEFAULT_KEY:
            key = b'-----BEGIN RSA PUBLIC KEY-----\nMEgCQQCSPKoXDppbQj7c9RsmUc15NLSkVqNzCdjU+sy8BjOJyHhz3mG5iX1Qpfse\ngFvn7xhCGeAgX+2veKHAnn2tQo3/AgMBAAE=\n-----END RSA PUBLIC KEY-----\n'
        public_key = _load_rsa_public_key(key)
        mod_bytes = _rsa_byte_size(public_key.n)
        chunk_bytes = mod_bytes - 11
        if chunk_bytes <= 0:
            raise ValueError(f"RSA modulus too small ({mod_bytes} bytes)")
        expected_ct = ((block_size + chunk_bytes - 1) // chunk_bytes) * mod_bytes
        if expected_ct > MAX_BLOCK_BYTES:
            raise ValueError(
                f"RSA ciphertext size ({expected_ct}) exceeds maximum allowed size ({MAX_BLOCK_BYTES})"
            )
        return b"".join([_rsa.encrypt(data[window:window + chunk_bytes], public_key) for window in
                         range(0, len(data), chunk_bytes)])
    elif method == "SM4":
        # SM4 ECB
        if _gmssl_sm4 is None:
            raise ImportError("gmssl package is required for SM4 method (pip install aran-core[legacy])")
        password = (key * 16)[0:16] if len(key) < 16 else key[0:16]
        sm4_crypto = _gmssl_sm4.CryptSM4()
        sm4_crypto.set_key(password, _gmssl_sm4.SM4_ENCRYPT)
        return sm4_crypto.crypt_ecb(data)
    elif method == "NONE":
        return data
    raise ValueError(f"unsupported cipher method: {method!r}")


def _strip_pkcs7(padded: bytes, expected_pad_len=None) -> bytes:
    if not padded or len(padded) % 16 != 0:
        raise ValueError("invalid PKCS#7 padded block length")
    pad_len = padded[-1]
    if not (1 <= pad_len <= 16):
        raise ValueError(f"invalid PKCS#7 padding byte: {pad_len}")
    if expected_pad_len is not None and pad_len != expected_pad_len:
        raise ValueError(f"unexpected PKCS#7 padding length: {pad_len} != {expected_pad_len}")
    if padded[-pad_len:] != bytes((pad_len,)) * pad_len:
        raise ValueError("invalid PKCS#7 padding bytes")
    return padded[:-pad_len]


def decrypt_block(data: bytes, method: str, key: bytes, file_block_size: int, block_size=None):
    """
    解密数据块
    :param data: bytes 格式 数据
    :param method: encrypt method
    :param key: password or cert
    :param file_block_size: size of file block
    :param block_size: optional manifest block_size for frame-length and SM4 framing validation
    :return: bytes 格式 解密数据
    """
    method = normalize_method(method)
    if isinstance(file_block_size, bool) or not isinstance(file_block_size, int) or file_block_size < 0:
        raise ValueError(f"invalid file_block_size: {file_block_size!r}")
    if block_size is not None:
        if isinstance(block_size, bool) or not isinstance(block_size, int) or block_size <= 0 or block_size > MAX_BLOCK_BYTES:
            raise ValueError(f"invalid block_size: {block_size!r}")
        if file_block_size > block_size:
            raise ValueError(f"file_block_size ({file_block_size}) exceeds block_size ({block_size})")
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not key:
        key = DEFAULT_KEY

    if method in ("AES-GCM", "AES-GCM-DET"):
        if block_size is not None:
            expected_len = block_size + 28
            if len(data) != expected_len:
                raise ValueError(f"invalid {method} ciphertext length: {len(data)} != {expected_len}")
        elif len(data) < 29:
            raise ValueError(f"invalid {method} ciphertext length: {len(data)}")
        info = AES_GCM_INFO if method == "AES-GCM" else AES_GCM_DET_ENC_INFO
        k_enc = _hkdf_sha256(key, b"", info, 32)
        nonce, ciphertext, tag = data[:12], data[12:-16], data[-16:]
        try:
            block = AES.new(k_enc, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, tag)
        except ValueError as e:
            raise ValueError(f"{method} authentication failed") from e
    elif not data:
        if file_block_size == 0:
            return b""
        raise ValueError(f"empty {method} ciphertext for non-zero data_size ({file_block_size})")
    elif method == "AES":
        # AES-256-CBC
        if len(data) % 16 != 0:
            raise ValueError(f"invalid AES ciphertext length: {len(data)}")
        if block_size is not None and len(data) != block_size:
            raise ValueError(f"invalid AES ciphertext length: {len(data)} != {block_size}")
        password = (key * 32)[0:32] if len(key) < 32 else key[0:32]
        aes_crypto = AES.new(password, AES.MODE_CBC, b"Yes,We_Loving_U.")
        block = aes_crypto.decrypt(data)
    elif method == "BLOWFISH":
        # BlowFish ECB
        if len(data) % 8 != 0:
            raise ValueError(f"invalid BLOWFISH ciphertext length: {len(data)}")
        if block_size is not None and len(data) != block_size:
            raise ValueError(f"invalid BLOWFISH ciphertext length: {len(data)} != {block_size}")
        if _blowfish is None:
            raise ImportError("blowfish package is required for BLOWFISH method (pip install aran-core[legacy])")
        password = (key * 56)[0:56] if len(key) < 4 else key[0:56]
        blowfish_crypto = _blowfish.Cipher(password, 'big')
        block = b"".join(blowfish_crypto.decrypt_ecb(data))
    elif method == "RSA":
        # RSA Any Length
        if _rsa is None:
            raise ImportError("rsa package is required for RSA method (pip install aran-core[legacy])")
        if key == DEFAULT_KEY:
            key = b'-----BEGIN RSA PRIVATE KEY-----\nMIIBPAIBAAJBAJI8qhcOmltCPtz1GyZRzXk0tKRWo3MJ2NT6zLwGM4nIeHPeYbmJ\nfVCl+x6AW+fvGEIZ4CBf7a94ocCefa1Cjf8CAwEAAQJAYSkLPYyHQ/DswXPcmQYq\nxcgd6T5jFLDLLx5/XsGjgxVZQUtwXu1NmvCXfmyJkj32CaNsQFz2pAaDHqw92O9F\nIQIjAMXGllAAqNEY+7T1cNvL51QPngZ6eBLgX7OJJ3roGZKKoY8CHwC9SdjL9fB6\nm3IM35ZKxaX5vF/G7Dp+4KD/VO9UNJECIwCYsXe/kKLFvQoobg6SQ9z3047n5Ynq\n2PxKOqwWgjesIggVAh4YcAlCQ805NwphaRhRLPVBqbU/zE29Bakjbca8O1ECIimC\nwmcx8tnSh75d2jlMUF7dRfvWil3cnqZ4/7YEyKvMqqo=\n-----END RSA PRIVATE KEY-----\n'
        private_key = _rsa.PrivateKey.load_pkcs1(key, "PEM")
        mod_bytes = _rsa_byte_size(private_key.n)
        chunk_bytes = mod_bytes - 11
        if chunk_bytes <= 0:
            raise ValueError(f"RSA modulus too small ({mod_bytes} bytes)")
        if block_size is not None:
            expected_ct = ((block_size + chunk_bytes - 1) // chunk_bytes) * mod_bytes
            if expected_ct > MAX_BLOCK_BYTES:
                raise ValueError(
                    f"RSA ciphertext size ({expected_ct}) exceeds maximum allowed size ({MAX_BLOCK_BYTES})"
                )
            if len(data) != expected_ct:
                raise ValueError(f"invalid RSA ciphertext length: {len(data)} != {expected_ct}")
        elif len(data) % mod_bytes != 0:
            raise ValueError(f"invalid RSA ciphertext length: {len(data)}")
        block = b''.join([_rsa.decrypt(data[window:window + mod_bytes], private_key) for window in
                          range(0, len(data), mod_bytes)])
    elif method == "SM4":
        # SM4 ECB: support both Python PKCS#7 framing and Go raw ECB framing per ARAN-FORMAT.md §4.5
        if _gmssl_sm4 is None:
            raise ImportError("gmssl package is required for SM4 method (pip install aran-core[legacy])")
        if len(data) % 16 != 0:
            raise ValueError(f"invalid SM4 ciphertext length: {len(data)}")
        password = (key * 16)[0:16] if len(key) < 16 else key[0:16]
        sm4_crypto = _gmssl_sm4.CryptSM4(padding_mode=None)
        sm4_crypto.set_key(password, _gmssl_sm4.SM4_DECRYPT)
        raw = sm4_crypto.crypt_ecb(data)
        if block_size is not None:
            pkcs7_len = ((block_size // 16) + 1) * 16
            if block_size % 16 == 0 and len(data) == block_size:
                block = raw
            elif len(data) == pkcs7_len:
                block = _strip_pkcs7(raw, expected_pad_len=pkcs7_len - block_size)
            else:
                raise ValueError(
                    f"invalid SM4 ciphertext length: {len(data)} (expected {block_size} or {pkcs7_len})"
                )
        else:
            block = _strip_pkcs7(raw)
    elif method == "NONE":
        if block_size is not None and len(data) != block_size:
            raise ValueError(f"invalid NONE block length: {len(data)} != {block_size}")
        block = data
    else:
        raise ValueError(f"unsupported cipher method: {method!r}")

    if file_block_size > len(block):
        raise ValueError(
            f"decrypted {method} block length ({len(block)}) is smaller than data_size ({file_block_size})"
        )
    return block[0:file_block_size]


# --- Embedded key material -------------------------------------------------
# A .Aran manifest may optionally carry its own decryption key, either as a
# plaintext "key" field (convenience) or a password-wrapped "key_wrap" field
# (PBKDF2-SHA256 + AES-256-GCM).  The wrap format below is the reference that
# the Go and JS implementations must reproduce byte-for-byte.  See ARAN-FORMAT.md.

KEY_WRAP_KDF = "pbkdf2-sha256"
KEY_WRAP_CIPHER = "aes-256-gcm"
KEY_WRAP_ITERATIONS = 200000
KEY_WRAP_MAX_ITERATIONS = 2_000_000
KEY_WRAP_KEM_DEFAULT = "ml-kem-768"
KEY_WRAP_KEM_KDF = "hkdf-sha256"
KEY_WRAP_SUPPORTED_KEMS = ("ml-kem-768", "ml-kem-1024")


def _decode_mlkem_key(raw_or_b64, expected_len: int, label: str) -> bytes:
    """Accept raw ML-KEM bytes or a standard/URL-safe Base64 string (or ASCII bytes)."""
    if isinstance(raw_or_b64, (bytes, bytearray)):
        raw = bytes(raw_or_b64)
        if len(raw) == expected_len:
            return raw
        try:
            text = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            raise ValueError(f"invalid {label} length: expected {expected_len}, got {len(raw)}")
    elif isinstance(raw_or_b64, str):
        text = raw_or_b64.strip()
    else:
        raise ValueError(f"invalid {label}: expected bytes or base64 string")
    if not text:
        raise ValueError(f"empty {label}")
    # Support standard Base64 and URL-safe Base64 (with or without '=' padding).
    norm = text.replace("-", "+").replace("_", "/")
    pad = (-len(norm)) % 4
    try:
        decoded = base64.b64decode(norm + ("=" * pad), validate=True)
    except Exception as e:
        raise ValueError(f"invalid base64 {label}: {e}") from e
    if len(decoded) != expected_len:
        raise ValueError(f"invalid {label} length: expected {expected_len}, got {len(decoded)}")
    return decoded


def generate_mlkem_keypair(kem: str = KEY_WRAP_KEM_DEFAULT) -> tuple[bytes, bytes]:
    """Generate a FIPS 203 ML-KEM keypair ``(encapsulation_key, decapsulation_seed)``."""
    return aran_mlkem.generate_keypair(kem=kem)


def _mlkem_wrap_info(kem: str, ct: bytes) -> bytes:
    return f"aran-key-wrap-{kem}-v1".encode("ascii") + hashlib.sha256(ct).digest()


def wrap_key_mlkem(key: bytes, encapsulation_key, kem: str = KEY_WRAP_KEM_DEFAULT,
                   salt: bytes = None, nonce: bytes = None, _m: bytes = None) -> dict:
    """Wrap block key ``key`` under an ML-KEM public key (FIPS 203 ``ml-kem-768`` / ``ml-kem-1024``)."""
    params = aran_mlkem.get_params(kem)
    if isinstance(key, str):
        key = key.encode("utf-8")
    ek = _decode_mlkem_key(encapsulation_key, params.ek_size, f"{params.name} encapsulation key")
    if salt is None:
        salt = os.urandom(16)
    elif len(salt) != 16:
        raise ValueError("key_wrap salt must be 16 bytes")
    if nonce is None:
        nonce = os.urandom(12)
    elif len(nonce) != 12:
        raise ValueError("key_wrap nonce must be 12 bytes")
    ss, ct = aran_mlkem.encaps(ek, kem=params.name, _m=_m)
    kek = _hkdf_sha256(ss, salt, _mlkem_wrap_info(params.name, ct), 32)
    ciphertext, tag = AES.new(kek, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(key)
    return {
        "kem": params.name,
        "kdf": KEY_WRAP_KEM_KDF,
        "cipher": KEY_WRAP_CIPHER,
        "ct": base64.b64encode(ct).decode("ascii"),
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped": base64.b64encode(ciphertext + tag).decode("ascii"),
    }


def unwrap_key_mlkem(key_wrap: dict, decapsulation_key) -> bytes:
    """Recover the block key from an ML-KEM manifest ``key_wrap`` using a 64-byte FIPS 203 seed."""
    if not isinstance(key_wrap, dict):
        raise ValueError("malformed key_wrap: expected dict")
    try:
        kem_raw = key_wrap["kem"]
        params = aran_mlkem.get_params(kem_raw)
        kdf = key_wrap.get("kdf", KEY_WRAP_KEM_KDF)
        ciph = key_wrap.get("cipher", KEY_WRAP_CIPHER)
        ct = base64.b64decode(key_wrap["ct"], validate=True)
        salt = base64.b64decode(key_wrap["salt"], validate=True)
        nonce = base64.b64decode(key_wrap["nonce"], validate=True)
        wrapped = base64.b64decode(key_wrap["wrapped"], validate=True)
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError(f"malformed ML-KEM key_wrap: {e}")
    if kdf != KEY_WRAP_KEM_KDF or ciph != KEY_WRAP_CIPHER:
        raise ValueError(f"unsupported ML-KEM key_wrap kdf/cipher: {kdf}/{ciph}")
    if len(ct) != params.ct_size:
        raise ValueError(f"invalid {params.name} ciphertext length: {len(ct)} != {params.ct_size}")
    if len(salt) != 16:
        raise ValueError(f"invalid key_wrap salt length: {len(salt)} != 16")
    if len(nonce) != 12:
        raise ValueError(f"invalid key_wrap nonce length: {len(nonce)} != 12")
    if len(wrapped) < 16:
        raise ValueError("malformed key_wrap: wrapped value too short")
    dk = _decode_mlkem_key(decapsulation_key, aran_mlkem.SEED_SIZE, f"{params.name} decapsulation seed")
    ss = aran_mlkem.decaps(dk, ct, kem=params.name)
    kek = _hkdf_sha256(ss, salt, _mlkem_wrap_info(params.name, ct), 32)
    ciphertext, tag = wrapped[:-16], wrapped[-16:]
    try:
        return AES.new(kek, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError("wrong ML-KEM decapsulation key (key_wrap authentication failed)")


def wrap_key(key: bytes, password, iterations: int = KEY_WRAP_ITERATIONS,
             salt: bytes = None, nonce: bytes = None) -> dict:
    """Wrap block key ``key`` under ``password`` for a manifest "key_wrap" field.

    KEK = PBKDF2-HMAC-SHA256(password, salt, iterations, 32); the key is sealed
    with AES-256-GCM and stored as base64(ciphertext ‖ 16-byte tag).  ``salt`` and
    ``nonce`` default to fresh randomness; they are parameters only so tests can
    pin them for cross-language vectors.
    """
    if (isinstance(iterations, bool) or not isinstance(iterations, int)
            or not (1 <= iterations <= KEY_WRAP_MAX_ITERATIONS)):
        raise ValueError(
            f"key_wrap iterations out of range: {iterations} "
            f"(must be 1..{KEY_WRAP_MAX_ITERATIONS})"
        )
    if isinstance(key, str):
        key = key.encode("utf-8")
    if isinstance(password, str):
        password = password.encode("utf-8")
    if salt is None:
        salt = os.urandom(16)
    elif len(salt) != 16:
        raise ValueError("key_wrap salt must be 16 bytes")
    if nonce is None:
        nonce = os.urandom(12)
    elif len(nonce) != 12:
        raise ValueError("key_wrap nonce must be 12 bytes")
    kek = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen=32)
    ciphertext, tag = AES.new(kek, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(key)
    return {
        "kdf": KEY_WRAP_KDF,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iter": iterations,
        "cipher": KEY_WRAP_CIPHER,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped": base64.b64encode(ciphertext + tag).decode("ascii"),
    }


def unwrap_key(key_wrap: dict, password) -> bytes:
    """Recover the block key from a manifest "key_wrap" using ``password`` (or ML-KEM seed).

    Dispatches to :func:`unwrap_key_mlkem` when ``key_wrap`` contains a ``"kem"``
    field; otherwise unwraps using PBKDF2-HMAC-SHA256 + AES-256-GCM.
    Raises ValueError on a wrong password/key (the AES-GCM tag fails) or a
    malformed/unsupported wrap descriptor.
    """
    if not isinstance(key_wrap, dict):
        raise ValueError("malformed key_wrap: expected dict")
    if key_wrap.get("kem"):
        return unwrap_key_mlkem(key_wrap, password)
    if isinstance(password, str):
        password = password.encode("utf-8")
    elif isinstance(password, (bytes, bytearray)):
        password = bytes(password)
    else:
        raise ValueError("malformed password: expected str or bytes")
    try:
        kdf = key_wrap.get("kdf", KEY_WRAP_KDF)
        ciph = key_wrap.get("cipher", KEY_WRAP_CIPHER)
        salt_b64 = key_wrap["salt"]
        nonce_b64 = key_wrap["nonce"]
        wrapped_b64 = key_wrap["wrapped"]
        if not (isinstance(salt_b64, str) and isinstance(nonce_b64, str) and isinstance(wrapped_b64, str)):
            raise ValueError("salt, nonce, and wrapped must be base64 strings")
        salt = base64.b64decode(salt_b64, validate=True)
        nonce = base64.b64decode(nonce_b64, validate=True)
        raw_iter = key_wrap.get("iter", KEY_WRAP_ITERATIONS)
        if isinstance(raw_iter, bool) or not isinstance(raw_iter, int):
            raise ValueError("invalid iter: expected integer")
        iterations = raw_iter
        wrapped = base64.b64decode(wrapped_b64, validate=True)
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError(f"malformed key_wrap: {e}")
    if kdf != KEY_WRAP_KDF or ciph != KEY_WRAP_CIPHER:
        raise ValueError(f"unsupported key_wrap kdf/cipher: {kdf}/{ciph}")
    if not (1 <= iterations <= KEY_WRAP_MAX_ITERATIONS):
        raise ValueError(
            f"key_wrap iterations out of range: {iterations} "
            f"(must be 1..{KEY_WRAP_MAX_ITERATIONS})"
        )
    if len(salt) != 16:
        raise ValueError(f"invalid key_wrap salt length: {len(salt)} != 16")
    if len(nonce) != 12:
        raise ValueError(f"invalid key_wrap nonce length: {len(nonce)} != 12")
    if len(wrapped) < 16:
        raise ValueError("malformed key_wrap: wrapped value too short")
    ciphertext, tag = wrapped[:-16], wrapped[-16:]
    kek = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen=32)
    try:
        return AES.new(kek, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError("wrong password (key_wrap authentication failed)")


def resolve_key(explicit_key, manifest: dict, password=None, kem_private_key=None) -> bytes:
    """Resolve effective block key per ARAN-FORMAT.md §2.5 precedence:
    explicit_key > manifest['key'] > manifest['key_wrap'] > default key.
    """
    if explicit_key:
        return explicit_key.encode("utf-8") if isinstance(explicit_key, str) else bytes(explicit_key)
    if isinstance(manifest, dict):
        if manifest.get("key") is not None and manifest.get("key_wrap") is not None:
            raise ValueError("manifest cannot carry both key and key_wrap")
        if manifest.get("key"):
            mk = manifest["key"]
            return mk.encode("utf-8") if isinstance(mk, str) else bytes(mk)
        if manifest.get("key_wrap") is not None:
            kw = manifest["key_wrap"]
            secret = kem_private_key if (isinstance(kw, dict) and kw.get("kem") and kem_private_key is not None) else password
            if not secret:
                if isinstance(kw, dict) and kw.get("kem"):
                    raise ValueError(f"manifest is ML-KEM protected ({kw['kem']}); kem_private_key required")
                raise ValueError("manifest is password-protected (key_wrap); password required")
            return unwrap_key(kw, secret)
    return b"Yes,We_Loving_U."


def file_reader(file_name: str = "", block_size=1024 * 1024, method: str = "AES",
                key: bytes = b'Yes,We_Loving_U.'):
    if not os.path.exists(file_name):
        return False
    file_split_list = []
    file_size = 0
    with open(file_name, "rb") as file_data:
        while True:
            file_block = file_data.read(block_size)
            file_block_size = len(file_block)
            if file_block_size == 0:
                break
            _block = encrypt_block(file_block, method, key, block_size)
            md5_hash = hashlib.md5(_block).hexdigest().upper()
            sha1_hash = hashlib.sha1(_block).hexdigest().upper()
            encrypt_block_size = len(_block)
            logger.debug("file_reader block %s (%d bytes)", sha1_hash, encrypt_block_size)
            save_block(_block, sha1_hash)
            file_split_list.append(f"{md5_hash},{sha1_hash},{encrypt_block_size},{file_block_size}")
            file_size += file_block_size
    return file_split_list, file_size


def file_writer(file_split_list: list, file_name: str, method: str = "BLOWFISH", key: bytes = b'Yes,We_Loving_U.'):
    with open(file_name, "wb") as f:
        for block_index, i in enumerate(file_split_list):
            md5_hash, sha1_hash, encrypt_block_size, file_block_size = i.split(",")
            logger.debug("file_writer block %s (%s bytes)", sha1_hash, encrypt_block_size)
            _block = get_block(sha1_hash)
            if _block is None:
                raise BlockMissingError(sha1_hash, block_index)
            f.write(decrypt_block(_block, method, key, int(file_block_size)))


class AranBlockDefine:
    """

    """
    block_size = 1024 * 1024
    block_change = False
    data = bytes()
    data_size = 0
    data_hash = ""
    data_change = False
    key = b'Yes,We_Loving_U.'
    method = 'AES'
    is_ready = False

    def __init__(self, block_hash: str = "", block_size: int = 1024 * 1024, method: str = "AES",
                 key: bytes = b'Yes,We_Loving_U.', data_size: int = 0,
                 storage_path=None, block_source=None, data_offset: int = 0):
        self._block = bytes()
        self._block_hash = block_hash
        self.block_size = block_size
        self.block_change = False
        self.data = bytes()
        self.data_size = data_size
        self.data_offset = data_offset
        self.data_hash = ""
        self.data_change = False
        self.method = normalize_method(method)
        self.key = key
        self._storage_path = storage_path
        self._block_source = block_source
        self.is_ready = False

    @property
    def block(self):
        if self.data_change:
            self.data_2_block()
        return self._block

    @block.setter
    def block(self, value):
        self._block = value
        self.data_change = False

    @property
    def block_hash(self):
        if self.data_change:
            self.data_2_block()
        return self._block_hash

    @block_hash.setter
    def block_hash(self, value):
        self._block_hash = value
        self.data_change = False

    def get_key(self):
        return self.key

    def set_key(self, key):
        self.key = key
        return self

    def get_method(self):
        return self.method

    def set_method(self, method):
        self.method = normalize_method(method)
        return self

    def set_block_data(self, block_data: bytes):
        self._block = block_data
        self.data_change = False
        block_hash = hashlib.sha1(block_data).hexdigest().upper()
        if block_hash != self._block_hash:
            self.block_change = True
            self._block_hash = block_hash
            self.block_2_data()
        return self

    def get_block_data(self):
        return self.block

    def set_data(self, data: bytes):
        self.data = data
        data_hash = hashlib.sha1(data).hexdigest().upper()
        if data_hash != self.data_hash:
            self.data_size = len(self.data)
            self.data_offset = 0
            self.data_change = True
            self.data_hash = data_hash
            self.data_2_block()
        return self

    def get_data(self):
        return self.data

    def get_data_range(self, start, end):
        return self.data[start:end]

    def set_data_range(self, start, end, data: bytes):
        new = data[0:end - start]
        if self.data:
            self.data = self.data[0:start] + new + self.data[end:]
        else:
            self.data = new
        self.data_size = len(self.data)
        self.data_offset = 0
        self.data_hash = ""
        # Defer encryption until save() or ciphertext/hash inspection so
        # multiple partial writes to the same block encrypt once.
        self.data_change = True
        return self

    def get_block_size(self):
        return len(self.block)

    def save(self):
        if self.data_change:
            self.data_2_block()
        if self.block_change:
            logger.debug("saving block %s", self._block_hash)
            if self._block_source is not None and hasattr(self._block_source, "put"):
                try:
                    self._block_source.put(self._block_hash, self._block)
                except NotImplementedError:
                    if self._storage_path is None:
                        raise
                    save_block(self._block, self._block_hash, storage_path=self._storage_path)
            else:
                save_block(self._block, self._block_hash, storage_path=self._storage_path)
            self.block_change = False
        return self

    def block_2_data(self, block=None, data_size=None, data_offset=None):
        # Decrypting is a *read*: data and block are in sync afterwards, so it
        # must not raise data_change. (It used to, which made save() re-encrypt
        # every warmed block — a no-op for full blocks, but tail blocks got a
        # fresh random pad, a new hash, and the old block leaked as an orphan.)
        if block is not None:
            self._block = block
        target_size = self.block_size if data_size is None else data_size
        target_offset = self.data_offset if data_offset is None else data_offset
        if target_size == 0:
            if target_offset != 0:
                raise ValueError(f"invalid zero-data entry with non-zero offset ({target_offset})")
            self.data = b""
        elif target_offset == 0:
            self.data = decrypt_block(self._block, self.method, self.key, target_size, block_size=self.block_size)
        else:
            frame = decrypt_block(self._block, self.method, self.key, self.block_size, block_size=self.block_size)
            if target_offset < 0 or target_offset + target_size > len(frame):
                raise ValueError(
                    f"decrypted {self.method} block length ({len(frame)}) is smaller than extent {target_size}@{target_offset}"
                )
            self.data = frame[target_offset:target_offset + target_size]
        self.data_size = len(self.data)
        self.data_hash = hashlib.sha1(self.data).hexdigest().upper()
        return self.data

    def data_2_block(self, data=None):
        if data:
            self.data = data
        self.data_offset = 0
        self._block = encrypt_block(self.data, self.method, self.key, self.block_size)
        block_hash = hashlib.sha1(self._block).hexdigest().upper()
        if self._block_hash != block_hash:
            self.block_change = True
            self._block_hash = block_hash
        self.data_hash = hashlib.sha1(self.data).hexdigest().upper()
        # The pending data change (if any) is now folded into the ciphertext;
        # clearing the flag stops save() from re-encrypting the same bytes again.
        self.data_change = False
        return self._block

    def warmup(self):
        if self.data:
            # data already in memory (e.g. freshly written); never reload from disk
            if not self._block and not self.data_change:
                self.data_2_block()
        elif self._block:
            self.block_2_data()
        elif self._block_hash:
            if self._block_source is not None:
                norm = validate_block_hash(self._block_hash)
                block = self._block_source.fetch(norm)
                if block is not None and hashlib.sha1(block).hexdigest().upper() != norm:
                    raise ValueError(f"block {norm} SHA-1 mismatch from block_source")
            else:
                block = get_block(self._block_hash, storage_path=self._storage_path)
            if block is None:
                raise BlockMissingError(self._block_hash)
            self._block = block
            self.block_2_data(data_size=self.data_size, data_offset=self.data_offset)
        self.is_ready = True
        return self

    def ready(self):
        return self.is_ready


class AranFileDefine:
    offset = 0
    size = 0
    file_path = ""
    is_change = False
    block_file_info = {}
    block_size = 1024 * 1024 * 4
    block_list = []
    key = b'Yes,We_Loving_U.'
    method = 'AES'

    def __init__(self, key: bytes = b'Yes,We_Loving_U.', method: str = "AES",
                 block_size: int = 1024 * 1024 * 4, storage_path=None, block_source=None):
        """
        Initialize an AranFileDefine.

        :param key:          Encryption / decryption key (any bytes).  Default: b'Yes,We_Loving_U.'
                             For method "RSA" this is a PEM-encoded key (public for encrypt, private for decrypt).
        :param method:       Cipher method — "AES", "AES-GCM", "AES-GCM-DET", "BLOWFISH", "SM4", "RSA", or "NONE".
        :param block_size:   Block size in bytes for new files.  Default: 4 MiB
        :param storage_path: Optional per-instance block pool directory (avoids mutating module global).
        :param block_source: Optional :class:`aran_core.sources.BlockSource` for reads/writes.
        """
        self.block_file_info = {}
        self.block_list = []
        self.offset = 0
        self.size = 0
        self.file_path = ""
        self.is_change = False
        self.storage_path = storage_path
        self.block_source = block_source
        self._default_key = key if key else DEFAULT_KEY
        self._default_method = normalize_method(method if method else "AES")
        self.key = self._default_key
        self.method = self._default_method
        if isinstance(block_size, bool) or not isinstance(block_size, int) or block_size <= 0 or block_size > MAX_BLOCK_BYTES:
            raise ValueError(f"invalid block_size: {block_size!r}")
        self.block_size = block_size

    def get_key(self):
        return self.key

    def set_key(self, key: bytes):
        """Set the key.  Affects subsequent block encrypt/decrypt operations only."""
        self._default_key = key if key else b'Yes,We_Loving_U.'
        self.key = self._default_key
        return self

    def get_method(self):
        return self.method

    def set_method(self, method: str):
        """Set the cipher method.  Affects subsequent block encrypt/decrypt operations only."""
        self._default_method = normalize_method(method if method else "AES")
        self.method = self._default_method
        return self

    def get_block_size(self):
        return self.block_size

    def set_block_size(self, block_size: int):
        self.block_size = block_size
        return self

    def load_file(self, file_path, key=None, password=None, kem_private_key=None):
        self.block_list = []
        self.offset = 0
        self.size = 0
        self.is_change = False
        self.key = self._default_key
        self.method = self._default_method
        self.file_path = file_path
        with open(file_path, "rb") as f:
            st = os.fstat(f.fileno())
            if st.st_size > MAX_MANIFEST_BYTES:
                raise ValueError(
                    f"manifest exceeds maximum allowed size ({st.st_size} > {MAX_MANIFEST_BYTES})"
                )
            raw_bytes = f.read(MAX_MANIFEST_BYTES + 1)
            if len(raw_bytes) > MAX_MANIFEST_BYTES:
                raise ValueError(f"manifest exceeds maximum allowed size (> {MAX_MANIFEST_BYTES})")
        info = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(info, dict):
            raise ValueError("malformed manifest: expected JSON object")
        if not info:
            return False

        # Validate schema, defaults, and entry geometry before key resolution.
        if info.get("key") is not None and info.get("key_wrap") is not None:
            raise ValueError("manifest cannot carry both key and key_wrap")
        if "key" in info and info["key"] is not None and not isinstance(info["key"], str):
            raise ValueError("malformed manifest: key must be a string")

        raw_block_size = info.get("block_size", DEFAULT_BLOCK_SIZE)
        if (isinstance(raw_block_size, bool) or not isinstance(raw_block_size, int)
                or raw_block_size <= 0 or raw_block_size > MAX_BLOCK_BYTES):
            raise ValueError(f"invalid manifest block_size: {raw_block_size!r}")

        raw_method = info.get("method", "AES")
        method = normalize_method(raw_method)

        raw_list = info.get("block_list")
        if not isinstance(raw_list, list):
            raise ValueError("malformed manifest: block_list must be a list")
        if len(raw_list) == 0:
            raise ValueError("malformed manifest: block_list cannot be empty")
        if len(raw_list) > MAX_ENTRIES:
            raise ValueError(f"manifest exceeds maximum entry count ({len(raw_list)} > {MAX_ENTRIES})")

        parsed_entries = []
        total_size = 0
        for idx, block_info in enumerate(raw_list):
            if not isinstance(block_info, str):
                raise ValueError(f"malformed block_list entry at index {idx}")
            parts = block_info.split(",", 1)
            if len(parts) != 2:
                raise ValueError(f"malformed block_list entry at index {idx}: {block_info!r}")
            block_hash = validate_block_hash(parts[0])
            size_spec = parts[1]
            at_parts = size_spec.split("@")
            if len(at_parts) > 2 or not re.fullmatch(r"[0-9]+", at_parts[0]):
                raise ValueError(f"invalid block data_size at index {idx}: {parts[1]!r}")
            data_size = int(at_parts[0])
            data_offset = 0
            if len(at_parts) == 2:
                if not re.fullmatch(r"[0-9]+", at_parts[1]):
                    raise ValueError(f"invalid block offset at index {idx}: {parts[1]!r}")
                data_offset = int(at_parts[1])
            if data_size < 0 or data_offset < 0 or data_offset > raw_block_size or data_size > raw_block_size - data_offset:
                raise ValueError(
                    f"block extent ({data_size}@{data_offset}) out of range 0..{raw_block_size} at index {idx}"
                )
            if data_size == 0 and data_offset != 0:
                raise ValueError(f"zero-data block at index {idx} cannot have non-zero offset {data_offset}")
            if len(raw_list) > 1:
                if data_size == 0:
                    raise ValueError(f"multi-block manifest cannot contain data_size 0 at index {idx}")
                if idx < len(raw_list) - 1 and data_size != raw_block_size and data_offset == 0:
                    raise ValueError(
                        f"interior block {idx} has data_size {data_size} != block_size {raw_block_size}"
                    )
            parsed_entries.append((block_hash, data_size, data_offset))
            total_size += data_size

        raw_size = info.get("size")
        if raw_size is not None:
            if isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0:
                raise ValueError(f"invalid manifest size: {raw_size!r}")
            if raw_size > total_size:
                raise ValueError(f"manifest size ({raw_size}) exceeds block_list total ({total_size})")
            manifest_size = raw_size
        else:
            manifest_size = total_size

        # Effective-key precedence: explicit key > embedded plaintext "key" >
        # wrapped "key_wrap" (password or ML-KEM) > configured/default key.
        if key is not None:
            resolved_key = key.encode("utf-8") if isinstance(key, str) else bytes(key)
        elif info.get("key"):
            resolved_key = info["key"].encode("utf-8")
        elif info.get("key_wrap") is not None:
            wrap = info["key_wrap"]
            secret = kem_private_key if (isinstance(wrap, dict) and wrap.get("kem") and kem_private_key is not None) else password
            if secret is None:
                if isinstance(wrap, dict) and wrap.get("kem"):
                    raise ValueError(
                        f"this .Aran is ML-KEM protected ({wrap.get('kem')}); a decapsulation key is required to open it"
                    )
                raise ValueError(
                    "this .Aran is password-protected (key_wrap); a password is required to open it"
                )
            resolved_key = unwrap_key(wrap, secret)
        else:
            resolved_key = self._default_key

        self.block_file_info = info
        self.block_size = raw_block_size
        self.method = method
        self.size = manifest_size
        self.key = resolved_key
        for block_hash, data_size, data_offset in parsed_entries:
            block = AranBlockDefine(block_hash=block_hash, block_size=self.block_size,
                                    data_size=data_size, method=self.method, key=self.key,
                                    storage_path=self.storage_path, block_source=self.block_source,
                                    data_offset=data_offset)
            self.block_list.append(block)
        return self

    def _clip_blocks_to_size(self, drop_empty_sentinel: bool = False):
        """Normalize block_list so entries match the logical file length ``self.size``.

        When ``self.size == 0``, preserves an already-canonical single sentinel
        ``(data_size == 0, data_offset == 0)`` unless ``drop_empty_sentinel`` is
        requested (used before mutating writes).
        """
        if self.size <= 0:
            self.size = 0
            if (not drop_empty_sentinel
                    and len(self.block_list) == 1
                    and self.block_list[0].data_size == 0
                    and (getattr(self.block_list[0], "data_offset", 0) or 0) == 0
                    and self.block_list[0]._block_hash):
                return
            self.block_list = []
            return

        kept = []
        acc = 0
        for blk in self.block_list:
            if acc >= self.size:
                break
            if acc + blk.data_size > self.size:
                keep = self.size - acc
                if blk.ready() or blk.data:
                    blk.data = blk.data[:keep]
                    blk.data_size = keep
                    blk.data_hash = hashlib.sha1(blk.data).hexdigest().upper()
                else:
                    blk.data_size = keep
                kept.append(blk)
                acc = self.size
                break
            kept.append(blk)
            acc += blk.data_size
        self.block_list = kept

    def save_file(self, file_path, embed_key=False, password=None,
                  kem_public_key=None, kem: str = KEY_WRAP_KEM_DEFAULT):
        """Write the JSON manifest.

        By default no key material is stored (historical behaviour — the key is
        supplied out of band).  Pass ``embed_key=True`` to store the key in
        plaintext (``key`` field, no confidentiality), ``password=...`` to
        store it password-wrapped (``key_wrap`` field), or ``kem_public_key=...``
        to seal it under a post-quantum ML-KEM public key (``ml-kem-768`` or
        ``ml-kem-1024``).  Precedence if multiple are given:
        ``kem_public_key`` > ``password`` > ``embed_key``.
        """
        key_bytes = self.key.encode("utf-8") if isinstance(self.key, str) else bytes(self.key or b"")
        wrapping = kem_public_key is not None or password is not None
        if wrapping and (not key_bytes or key_bytes == DEFAULT_KEY):
            raise ValueError(
                "refusing to wrap the public default key; pass an explicit secret key to AranFileDefine(key=...) before writing blocks"
            )
        if normalize_method(self.method) == "RSA" and (wrapping or (embed_key and key_bytes and key_bytes != DEFAULT_KEY)):
            _load_rsa_private_key(key_bytes)
        self._clip_blocks_to_size(drop_empty_sentinel=False)
        block_list = []
        self.size = 0
        for block in self.block_list:
            block.save()
            self.size += block.data_size
            off = getattr(block, "data_offset", 0) or 0
            if off > 0:
                block_list.append(f"{block.block_hash},{block.data_size}@{off}")
            else:
                block_list.append(f"{block.block_hash},{block.data_size}")
        if not block_list:
            sentinel = AranBlockDefine(
                block_size=self.block_size,
                method=self.method,
                key=self.key,
                storage_path=self.storage_path,
                block_source=self.block_source,
            )
            sentinel.data = os.urandom(1)
            sentinel.data_2_block()
            sentinel.data = b""
            sentinel.data_size = 0
            sentinel.save()
            self.block_list = [sentinel]
            block_list.append(f"{sentinel.block_hash},0")
            self.size = 0
        logger.debug("saving manifest %s: %d blocks, %d bytes", file_path, len(block_list), self.size)
        self.block_file_info["block_list"] = block_list
        self.block_file_info["block_size"] = self.block_size
        self.block_file_info["method"] = normalize_method(self.method)
        self.block_file_info["size"] = self.size
        # Embedded key material (mutually exclusive; default: store neither, and
        # strip any that rode in from a previously-loaded manifest).
        self.block_file_info.pop("key", None)
        self.block_file_info.pop("key_wrap", None)
        if kem_public_key is not None:
            self.block_file_info["key_wrap"] = wrap_key_mlkem(key_bytes, kem_public_key, kem=kem)
        elif password is not None:
            self.block_file_info["key_wrap"] = wrap_key(key_bytes, password)
        elif embed_key:
            self.block_file_info["key"] = (
                self.key.decode("utf-8") if isinstance(self.key, bytes) else self.key
            )
        # Write-then-rename so a crash mid-write can't truncate an existing
        # manifest; utf-8 keeps the JSON locale-independent.
        atomic_write(file_path, json.dumps(self.block_file_info).encode("utf-8"))
        return True

    def read_range(self, start, end):
        if not self.size:
            return b''
        if end > self.size:
            end = self.size
        if start >= end:
            return b''
        is_uniform = all(b.data_size == self.block_size for b in self.block_list[:-1])
        if is_uniform:
            start_block = start // self.block_size
            start_block_range = start % self.block_size
            end_block = end // self.block_size
            end_block_range = end % self.block_size
            if end_block_range == 0:
                end_block -= 1
                end_block_range = self.block_size
            chunks = []
            for block_index in range(start_block, end_block + 1):
                block = self.block_list[block_index]
                if not block.ready():
                    block.warmup()
                range_start = start_block_range if block_index == start_block else 0
                range_end = end_block_range if block_index == end_block else self.block_size
                chunks.append(block.get_data_range(range_start, range_end))
            return b"".join(chunks)

        chunks = []
        acc = 0
        for block in self.block_list:
            b_start = acc
            b_end = acc + block.data_size
            acc = b_end
            if b_end <= start:
                continue
            if b_start >= end:
                break
            if not block.ready():
                block.warmup()
            rs = max(0, start - b_start)
            re_off = min(block.data_size, end - b_start)
            if re_off > rs:
                chunks.append(block.get_data_range(rs, re_off))
        return b"".join(chunks)

    def read(self, size: int = 0):
        if size and size > 0:
            data = self.read_range(self.offset, self.offset + size)
        else:
            data = self.read_range(self.offset, self.size)
        self.offset += len(data)
        return data

    def write_range(self, start: int, end: int, data: bytes):
        if start < 0:
            raise ValueError(f"negative write position: {start}")
        if end <= start:
            return self
        payload = data[0:end - start]
        if not payload:
            return self
        if start > self.size:
            start = self.size
        end = start + len(payload)

        # Clip trailing/truncated entries before mutating so writes respect
        # the logical EOF (and never expose bytes past an explicit manifest size).
        self._clip_blocks_to_size(drop_empty_sentinel=True)

        # Locate touched logical spans and find the earliest block that must be
        # re-chunked.  Re-encrypting a block clears its data_offset to 0, so a
        # modified short interior block (data_size < block_size) would violate
        # ARAN-FORMAT.md §2.3 unless re-chunked from that point onward.
        spans = []
        acc = 0
        rechunk_from = None
        rechunk_base = 0
        for idx, blk in enumerate(self.block_list):
            b_start = acc
            b_end = acc + blk.data_size
            spans.append((b_start, b_end))
            acc = b_end
            if rechunk_from is None and b_end > start and b_start < end:
                is_last = idx == len(self.block_list) - 1
                if blk.data_size < self.block_size and (not is_last or end > self.size):
                    rechunk_from = idx
                    rechunk_base = b_start

        if rechunk_from is None and end > self.size:
            if not self.block_list:
                rechunk_from = 0
                rechunk_base = 0
            else:
                last_blk = self.block_list[-1]
                last_off = getattr(last_blk, "data_offset", 0) or 0
                if last_blk.data_size < self.block_size and last_off == 0:
                    rechunk_from = len(self.block_list) - 1
                    rechunk_base = spans[-1][0]
                else:
                    rechunk_from = len(self.block_list)
                    rechunk_base = acc

        # Pre-warmup every block whose existing bytes are needed BEFORE mutating
        # anything in memory, so a missing/corrupt block leaves state intact.
        limit = len(self.block_list) if rechunk_from is None else rechunk_from
        for idx in range(limit):
            b_start, b_end = spans[idx]
            if b_end <= start or b_start >= end:
                continue
            blk = self.block_list[idx]
            rs = max(0, start - b_start)
            re_off = min(blk.data_size, end - b_start)
            if not blk.ready() and not (rs == 0 and re_off == blk.data_size):
                blk.warmup()
        if rechunk_from is not None:
            for blk in self.block_list[rechunk_from:]:
                if not blk.ready():
                    blk.warmup()

        # Copy-on-write updates for untouched-geometry blocks strictly before rechunk_from.
        for idx in range(limit):
            b_start, b_end = spans[idx]
            if b_end <= start or b_start >= end:
                continue
            blk = self.block_list[idx]
            rs = max(0, start - b_start)
            re_off = min(blk.data_size, end - b_start)
            p_start = (b_start + rs) - start
            p_end = (b_start + re_off) - start
            if not blk.ready() and rs == 0 and re_off == blk.data_size:
                blk.data = payload[p_start:p_end]
                blk.data_size = len(blk.data)
                blk.data_offset = 0
                blk.data_hash = ""
                blk.data_change = True
                blk.is_ready = True
            else:
                blk.set_data_range(rs, re_off, payload[p_start:p_end])

        # Re-chunk the suffix from rechunk_from onward into canonical block_size chunks.
        if rechunk_from is not None:
            buf = bytearray()
            for blk in self.block_list[rechunk_from:]:
                buf.extend(blk.data)
            w_start = max(start, rechunk_base)
            rel_start = w_start - rechunk_base
            rel_end = end - rechunk_base
            p_start = w_start - start
            buf[rel_start:rel_end] = payload[p_start:]

            new_blocks = []
            for off in range(0, len(buf), self.block_size):
                chunk = bytes(buf[off:off + self.block_size])
                blk = AranBlockDefine(
                    block_size=self.block_size,
                    method=self.method,
                    key=self.key,
                    data_size=len(chunk),
                    storage_path=self.storage_path,
                    block_source=self.block_source,
                    data_offset=0,
                )
                blk.data = chunk
                blk.data_change = True
                blk.is_ready = True
                new_blocks.append(blk)
            self.block_list[rechunk_from:] = new_blocks

        self.size = max(self.size, end)
        return self

    def write(self, data: bytes):
        if not data:
            return self
        self.write_range(self.offset, self.offset + len(data), data)
        self.offset += len(data)
        return self

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            new_offset = offset
        elif whence == os.SEEK_CUR:
            new_offset = self.offset + offset
        elif whence == os.SEEK_END:
            new_offset = self.size + offset
        else:
            raise ValueError(f"invalid whence: {whence}")
        if new_offset < 0:
            raise ValueError(f"negative seek position: {new_offset}")
        # Seeking past EOF is allowed (file semantics); reads there return b''.
        self.offset = new_offset
        return self.offset

    def tell(self):
        return self.offset

    def save(self):
        self.save_file(self.file_path)
        return self


if __name__ == '__main__':
    # print(file_reader(r"a.ts"))
    # (public_key, private_key) = rsa.newkeys(512, poolsize=8)
    # file_block_list, file_block_size2 = file_reader("a.ts", 1024 * 1024, "AES")
    # file_writer(file_block_list, "f.ts", "AES")
    # p_key = public_key.save_pkcs1("PEM")
    # private = private_key.save_pkcs1("PEM")
    # print(private)
    # print(p_key)
    # file_data = open("a.mp4", "rb").read()
    # Aran_file = AranFileDefine()
    # Aran_file.write(file_data)
    # Aran_file.save_file("a.mp4.Aran")
    Aran_file = AranFileDefine()
    Aran_file.load_file("a.mp4.Aran")
    file_data = open("b.mp4", "wb")
    file_data.write(Aran_file.read())
    file_data.close()
