"""Composable ciphertext block sources for aran-core (local pool, HTTP, UDP P2P, fallback)."""

import hashlib
import os
import urllib.error
import urllib.parse
import urllib.request

from . import engine


class BlockSource:
    """Base interface for ciphertext block retrieval (and optional storage)."""

    def fetch(self, block_hash: str):
        """Return verified ciphertext bytes for ``block_hash``, or ``None`` if absent."""
        raise NotImplementedError

    def put(self, block_hash: str, data: bytes) -> None:
        """Persist verified ciphertext bytes for ``block_hash`` if supported."""
        raise NotImplementedError("this BlockSource is read-only")

    def __call__(self, block_hash: str):
        return self.fetch(block_hash)


class LocalBlockStore(BlockSource):
    """Content-addressed block directory with atomic writes and SHA-1 verification."""

    def __init__(self, directory: str):
        self.directory = os.fspath(directory)

    def fetch(self, block_hash: str):
        return engine.get_block(block_hash, storage_path=self.directory)

    def put(self, block_hash: str, data: bytes) -> None:
        engine.save_block(data, block_hash, storage_path=self.directory)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects are not followed", headers, fp)


def _validate_http_base(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported HTTP block source scheme: {parsed.scheme!r}")
    if not parsed.netloc:
        raise ValueError("HTTP block source URL must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("HTTP block source URL must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("HTTP block source URL must not contain query or fragment")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/") + "/", "", ""))


class HttpBlockSource(BlockSource):
    """HTTP(S) ciphertext block source verifying SHA-1 and bounded block size."""

    def __init__(self, base_url: str, timeout: float = 10.0, headers: dict = None):
        self.base_url = _validate_http_base(base_url)
        self.timeout = float(timeout)
        self.headers = dict(headers or {})
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    @classmethod
    def from_manifest_url(cls, manifest_url: str, timeout: float = 10.0, headers: dict = None):
        parsed = urllib.parse.urlsplit(manifest_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("manifest URL must be http(s) with a host")
        if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
            raise ValueError("manifest URL must not contain userinfo, query, or fragment")
        base = f"{parsed.scheme}://{parsed.netloc}/meta/"
        return cls(base, timeout=timeout, headers=headers)

    def fetch(self, block_hash: str):
        norm = engine.validate_block_hash(block_hash)
        url = self.base_url + norm
        req = urllib.request.Request(url, headers=self.headers, method="GET")
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    raise OSError(f"HTTP {status} fetching block {norm}")
                cl = resp.headers.get("Content-Length")
                if cl is not None and cl.strip().isdigit() and int(cl.strip()) > engine.MAX_CIPHERTEXT_BYTES:
                    raise ValueError(f"block {norm} exceeds maximum size ({cl} > {engine.MAX_CIPHERTEXT_BYTES})")
                data = resp.read(engine.MAX_CIPHERTEXT_BYTES + 1)
                if len(data) > engine.MAX_CIPHERTEXT_BYTES:
                    raise ValueError(f"block {norm} exceeds maximum size (> {engine.MAX_CIPHERTEXT_BYTES})")
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return None
            raise OSError(f"HTTP {err.code} fetching block {norm}") from err
        if hashlib.sha1(data).hexdigest().upper() != norm:
            raise ValueError(f"block {norm} SHA-1 mismatch from HTTP source")
        return data


class P2PBlockSource(BlockSource):
    """Adapts :class:`aran_core.p2p.P2PResolver` as a :class:`BlockSource`."""

    def __init__(self, resolver):
        self.resolver = resolver

    def fetch(self, block_hash: str):
        norm = engine.validate_block_hash(block_hash)
        try:
            data = self.resolver.fetch(norm)
        except FileNotFoundError:
            return None
        if hashlib.sha1(data).hexdigest().upper() != norm:
            raise ValueError(f"block {norm} SHA-1 mismatch from P2P source")
        return data


class FallbackBlockSource(BlockSource):
    """Tries configured sources in order, returning the first SHA-1-verified block."""

    def __init__(self, sources):
        self.sources = list(sources)

    def put(self, block_hash: str, data: bytes) -> None:
        last_err = None
        for src in self.sources:
            put_fn = getattr(src, "put", None)
            if put_fn is None:
                continue
            try:
                put_fn(block_hash, data)
                return
            except NotImplementedError:
                continue
            except Exception as exc:
                last_err = exc
        if last_err is not None:
            raise last_err
        raise NotImplementedError("no writable source in FallbackBlockSource")

    def fetch(self, block_hash: str):
        norm = engine.validate_block_hash(block_hash)
        last_err = None
        for src in self.sources:
            try:
                data = src.fetch(norm) if hasattr(src, "fetch") else src(norm)
            except (OSError, ValueError) as err:
                last_err = err
                continue
            if data is None:
                continue
            if len(data) > engine.MAX_CIPHERTEXT_BYTES:
                last_err = ValueError(f"block {norm} exceeds maximum size")
                continue
            if hashlib.sha1(data).hexdigest().upper() != norm:
                last_err = ValueError(f"block {norm} SHA-1 mismatch")
                continue
            return data
        if last_err is not None:
            raise last_err
        return None
