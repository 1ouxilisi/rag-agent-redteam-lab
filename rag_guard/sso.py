"""OIDC / SSO authentication gate for RAG and Agent HTTP services (stdlib only).

The module verifies OpenID Connect ID tokens locally and enforces authentication in front
of ASGI (FastAPI/Starlette) and WSGI (Flask/Django) applications:

- ``OIDCVerifier`` validates JWTs signed with RS256/RS384/RS512 (JWKS, static or fetched
  over HTTP with a bounded no-redirect client and in-memory cache) or HS256/HS384/HS512
  (shared secret). Only algorithms explicitly allowed at construction time are accepted,
  so ``alg: none`` and algorithm downgrade attempts are rejected. ``iss``, ``aud``/``azp``,
  ``exp``, ``nbf``, ``iat``, ``sub``, optional ``nonce`` and extra required claims are
  checked; clock skew is bounded by ``leeway``.
- ``SSOGateMiddleware`` (ASGI) and ``SSOGateWSGIMiddleware`` (WSGI) protect configured
  path prefixes, leave public prefixes open, optionally enforce IdP group membership, and
  forward the authenticated identity to downstream handlers through ``X-Rag-Guard-*``
  headers (incoming spoofed copies are always stripped) and ``scope["rag_guard.sso"]`` /
  ``environ["rag_guard.sso"]``. Every allow/deny decision on a protected path is written
  to the shared ``AuditLogger`` as an ``sso_auth`` event (supports ``audit_chain=True``).

Only HTTP requests are gated; ASGI lifespan and WebSocket scopes pass through unchanged
(protect WebSocket endpoints separately if needed). Tokens are never logged.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import math
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLogger

__all__ = [
    "AuthDecision",
    "JWKSClient",
    "OIDCError",
    "OIDCVerifier",
    "SSO_EMAIL_HEADER",
    "SSO_GROUPS_HEADER",
    "SSO_SUBJECT_HEADER",
    "SSOGate",
    "SSOGateMiddleware",
    "SSOGateWSGIMiddleware",
    "parse_jwks",
]

SSO_SUBJECT_HEADER = "X-Rag-Guard-Subject"
SSO_EMAIL_HEADER = "X-Rag-Guard-Email"
SSO_GROUPS_HEADER = "X-Rag-Guard-Groups"

_SUPPORTED_ALGORITHMS = ("RS256", "RS384", "RS512", "HS256", "HS384", "HS512")
_RSA_ALGORITHMS = {
    "RS256": ("sha256", "3031300d060960864801650304020105000420"),
    "RS384": ("sha384", "3041300d060960864801650304020205000430"),
    "RS512": ("sha512", "3051300d060960864801650304020305000440"),
}
_HMAC_ALGORITHMS = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_TRACE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SAFE_HEADER_RE = re.compile(r"[^\x20-\x7e]")
_MAX_TOKEN_CHARS = 65_536
_MAX_JWKS_KEYS = 256
_MIN_RSA_BITS = 2048
_MIN_HMAC_BYTES = 32
_IDENTITY_HEADERS = (
    SSO_SUBJECT_HEADER.lower(),
    SSO_EMAIL_HEADER.lower(),
    SSO_GROUPS_HEADER.lower(),
)


class OIDCError(ValueError):
    """An ID token or JWKS document could not be trusted.

    ``code`` is a stable machine-readable reason (for example ``token_expired``,
    ``invalid_signature``, ``invalid_audience``, ``unknown_kid``, ``jwks_unavailable``).
    """

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


def _b64url_decode(segment: str, *, field: str) -> bytes:
    if not isinstance(segment, str) or not segment or not _B64URL_RE.fullmatch(segment):
        raise OIDCError("malformed_token", f"{field} is not valid base64url")
    if len(segment) % 4 == 1:
        raise OIDCError("malformed_token", f"{field} has an invalid length")
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError) as exc:
        raise OIDCError("malformed_token", f"{field} is not valid base64url") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _decode_json_object(raw: bytes, *, field: str, code: str = "malformed_token") -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise OIDCError(code, f"{field} is not a valid JSON object") from exc
    if not isinstance(value, dict):
        raise OIDCError(code, f"{field} must be a JSON object")
    return value


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _jwk_int(value: Any) -> int | None:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        return None
    if len(value) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        return None
    return int.from_bytes(raw, "big") if raw else None


def parse_jwks(document: Any) -> list[dict[str, Any]]:
    """Normalise a JWKS document (``{"keys": [...]}``) or key list into a list of dicts."""

    if isinstance(document, Mapping):
        if "keys" not in document:
            raise OIDCError("invalid_jwks", "JWKS document must contain a 'keys' array")
        items = document["keys"]
    elif isinstance(document, (list, tuple)):
        items = document
    else:
        raise OIDCError("invalid_jwks", "JWKS must be a JSON object or key list")
    if not isinstance(items, (list, tuple)):
        raise OIDCError("invalid_jwks", "JWKS 'keys' must be an array")
    if len(items) > _MAX_JWKS_KEYS:
        raise OIDCError("invalid_jwks", "JWKS contains too many keys")
    return [dict(item) for item in items if isinstance(item, Mapping)]


def _rsa_public_numbers(jwk: Mapping[str, Any], *, alg: str) -> tuple[int, int] | None:
    if jwk.get("kty") != "RSA":
        return None
    if jwk.get("use") not in (None, "sig"):
        return None
    key_ops = jwk.get("key_ops")
    if key_ops is not None and (not isinstance(key_ops, list) or "verify" not in key_ops):
        return None
    if jwk.get("alg") not in (None, alg):
        return None
    n = _jwk_int(jwk.get("n"))
    e = _jwk_int(jwk.get("e"))
    if n is None or e is None:
        return None
    if n.bit_length() < _MIN_RSA_BITS or e < 3 or e % 2 == 0 or e >= n:
        return None
    return n, e


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(  # noqa: D102 - urllib API
        self, req, fp, code, msg, headers, newurl
    ):  # pragma: no cover - trivial
        return None


class JWKSClient:
    """Bounded, cached JSON Web Key Set client.

    Uses ``urllib`` with redirects disabled, a hard response size limit, an HTTPS-only
    policy by default and an in-memory cache. ``force_refresh`` is rate limited by
    ``min_refresh_interval`` seconds so random ``kid`` values cannot trigger a fetch storm.
    Failures raise ``OIDCError("jwks_unavailable")`` so callers fail closed.
    """

    def __init__(
        self,
        jwks_uri: str,
        *,
        timeout: float = 5.0,
        max_bytes: int = 1_000_000,
        cache_ttl: float = 300.0,
        min_refresh_interval: float = 30.0,
        require_https: bool = True,
    ) -> None:
        if not isinstance(jwks_uri, str) or not jwks_uri.strip():
            raise ValueError("jwks_uri must be a non-empty URL")
        parsed = urllib.parse.urlsplit(jwks_uri)
        allowed_schemes = {"https"} if require_https else {"https", "http"}
        if parsed.scheme not in allowed_schemes:
            scheme_desc = "https" if require_https else "http or https"
            raise ValueError(f"jwks_uri must use {scheme_desc}")
        if not parsed.netloc or parsed.username is not None or parsed.password is not None:
            raise ValueError("jwks_uri must include a host and no embedded credentials")
        if parsed.fragment:
            raise ValueError("jwks_uri must not include a fragment")
        for name, value in (
            ("timeout", timeout),
            ("cache_ttl", cache_ttl),
            ("min_refresh_interval", min_refresh_interval),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
                raise ValueError(f"{name} must be a positive number")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        self.jwks_uri = jwks_uri
        self.timeout = float(timeout)
        self.max_bytes = max_bytes
        self.cache_ttl = float(cache_ttl)
        self.min_refresh_interval = float(min_refresh_interval)
        self._lock = threading.Lock()
        self._keys: list[dict[str, Any]] | None = None
        self._fetched_at = 0.0
        self._attempt_at = 0.0

    def fetch(self) -> list[dict[str, Any]]:
        """Fetch and parse the JWKS document without touching the cache."""

        opener = urllib.request.build_opener(_NoRedirectHandler)
        request = urllib.request.Request(
            self.jwks_uri,
            headers={"Accept": "application/json", "User-Agent": "rag-guard-sso"},
        )
        try:
            with opener.open(request, timeout=self.timeout) as response:
                status = getattr(response, "status", None) or response.getcode()
                if status != 200:
                    raise OIDCError("jwks_unavailable", f"JWKS endpoint returned HTTP {status}")
                raw = response.read(self.max_bytes + 1)
        except OIDCError:
            raise
        except Exception as exc:  # urllib raises a wide family of errors
            if isinstance(exc, urllib.error.HTTPError):
                with contextlib.suppress(Exception):
                    exc.close()
            raise OIDCError("jwks_unavailable", f"JWKS fetch failed: {type(exc).__name__}") from exc
        if len(raw) > self.max_bytes:
            raise OIDCError("jwks_unavailable", "JWKS response exceeds size limit")
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise OIDCError("jwks_unavailable", "JWKS response is not valid JSON") from exc
        return parse_jwks(document)

    def get_keys(self, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        """Return cached keys, fetching when the cache is empty, stale or refresh is forced."""

        with self._lock:
            now = time.monotonic()
            fresh = self._keys is not None and (now - self._fetched_at) < self.cache_ttl
            if not force_refresh and fresh:
                return self._keys  # type: ignore[return-value]
            if (
                force_refresh
                and self._keys is not None
                and (now - self._attempt_at) < self.min_refresh_interval
            ):
                return self._keys
            self._attempt_at = now
            keys = self.fetch()
            self._keys = keys
            self._fetched_at = time.monotonic()
            self._attempt_at = self._fetched_at
            return keys


class OIDCVerifier:
    """Verify OpenID Connect ID tokens (JWT) without third-party dependencies."""

    SUPPORTED_ALGORITHMS = _SUPPORTED_ALGORITHMS

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | Sequence[str],
        jwks: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
        jwks_uri: str | None = None,
        jwks_client: JWKSClient | None = None,
        hmac_secret: str | bytes | None = None,
        algorithms: Sequence[str] | None = None,
        leeway: float = 60.0,
        required_claims: Sequence[str] = (),
        jwks_timeout: float = 5.0,
        jwks_max_bytes: int = 1_000_000,
        jwks_cache_ttl: float = 300.0,
        jwks_min_refresh_interval: float = 30.0,
        jwks_allow_insecure_http: bool = False,
    ) -> None:
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("issuer must be a non-empty string")
        if isinstance(audience, str):
            audience_values = (audience,) if audience else ()
        elif isinstance(audience, Sequence):
            audience_values = tuple(audience)
        else:
            raise ValueError("audience must be a string or a sequence of strings")
        if not audience_values or any(not isinstance(a, str) or not a for a in audience_values):
            raise ValueError("audience must contain at least one non-empty string")
        self.issuer = issuer
        self.audience = audience_values

        has_keys = jwks is not None or jwks_uri is not None or jwks_client is not None
        sources = sum(x is not None for x in (jwks, jwks_uri, jwks_client))
        if sources > 1:
            raise ValueError("provide only one of jwks, jwks_uri or jwks_client")
        self._static_keys: list[dict[str, Any]] | None = None
        self._client: JWKSClient | None = None
        if jwks is not None:
            self._static_keys = parse_jwks(jwks)
        elif jwks_client is not None:
            if not isinstance(jwks_client, JWKSClient):
                raise TypeError("jwks_client must be a JWKSClient instance")
            self._client = jwks_client
        elif jwks_uri is not None:
            self._client = JWKSClient(
                jwks_uri,
                timeout=jwks_timeout,
                max_bytes=jwks_max_bytes,
                cache_ttl=jwks_cache_ttl,
                min_refresh_interval=jwks_min_refresh_interval,
                require_https=not jwks_allow_insecure_http,
            )

        if hmac_secret is not None:
            if isinstance(hmac_secret, str):
                secret_bytes = hmac_secret.encode("utf-8")
            elif isinstance(hmac_secret, bytes):
                secret_bytes = hmac_secret
            else:
                raise ValueError("hmac_secret must be str or bytes")
            if len(secret_bytes) < _MIN_HMAC_BYTES:
                raise ValueError(f"hmac_secret must be at least {_MIN_HMAC_BYTES} bytes")
            self._hmac_secret: bytes | None = secret_bytes
        else:
            self._hmac_secret = None

        if algorithms is None:
            selected: list[str] = []
            if has_keys:
                selected.append("RS256")
            if self._hmac_secret is not None:
                selected.append("HS256")
            if not selected:
                raise ValueError("one of jwks, jwks_uri, jwks_client or hmac_secret is required")
        else:
            if isinstance(algorithms, str):
                raise ValueError("algorithms must be a sequence of JWT algorithm names")
            selected = list(algorithms)
        if not selected or any(not isinstance(a, str) for a in selected):
            raise ValueError("algorithms must contain at least one algorithm name")
        for alg in selected:
            if alg not in _SUPPORTED_ALGORITHMS:
                raise ValueError(f"unsupported JWT algorithm: {alg}")
            if alg in _RSA_ALGORITHMS and not has_keys:
                raise ValueError(f"{alg} requires jwks, jwks_uri or jwks_client")
            if alg in _HMAC_ALGORITHMS and self._hmac_secret is None:
                raise ValueError(f"{alg} requires hmac_secret")
        if len(set(selected)) != len(selected):
            raise ValueError("algorithms must not contain duplicates")
        self.algorithms = tuple(selected)

        if isinstance(leeway, bool) or not isinstance(leeway, (int, float)) or leeway < 0:
            raise ValueError("leeway must be a non-negative number")
        self.leeway = float(leeway)

        if isinstance(required_claims, str):
            raise ValueError("required_claims must be a sequence of claim names")
        claims = tuple(required_claims)
        if any(not isinstance(c, str) or not c for c in claims):
            raise ValueError("required_claims must contain non-empty strings")
        self.required_claims = claims

    def verify(
        self,
        token: str,
        *,
        nonce: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Validate ``token`` and return its claims, or raise ``OIDCError``."""

        if not isinstance(token, str):
            raise OIDCError("malformed_token", "token must be a string")
        if not token or len(token) > _MAX_TOKEN_CHARS:
            raise OIDCError("malformed_token", "token is empty or too large")
        if token.count(".") != 2:
            raise OIDCError("malformed_token", "token must have three segments")
        header_b64, payload_b64, signature_b64 = token.split(".")
        header = _decode_json_object(_b64url_decode(header_b64, field="header"), field="header")
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self.algorithms:
            raise OIDCError("unsupported_algorithm", "token algorithm is not allowed")
        if "crit" in header:
            raise OIDCError("unsupported_header", "critical header extensions are not supported")
        kid = header.get("kid")
        if kid is not None and (not isinstance(kid, str) or not kid):
            raise OIDCError("malformed_token", "kid header must be a non-empty string")
        signature = _b64url_decode(signature_b64, field="signature")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        if alg in _RSA_ALGORITHMS:
            self._verify_rsa(alg, kid, signing_input, signature)
        else:
            self._verify_hmac(alg, signing_input, signature)
        payload = _decode_json_object(
            _b64url_decode(payload_b64, field="payload"), field="payload"
        )
        return self._verify_claims(payload, nonce=nonce, now=now)

    # -- signature verification ------------------------------------------------

    def _filter_rsa_keys(
        self, keys: Iterable[Mapping[str, Any]], kid: str | None, alg: str
    ) -> list[tuple[int, int]]:
        matched: list[tuple[int, int]] = []
        for jwk in keys:
            if kid is not None and jwk.get("kid") != kid:
                continue
            numbers = _rsa_public_numbers(jwk, alg=alg)
            if numbers is not None:
                matched.append(numbers)
        return matched

    def _candidate_rsa_keys(self, kid: str | None, alg: str) -> list[tuple[int, int]]:
        if self._static_keys is not None:
            candidates = self._filter_rsa_keys(self._static_keys, kid, alg)
        else:
            assert self._client is not None
            candidates = self._filter_rsa_keys(self._client.get_keys(), kid, alg)
            if not candidates:
                candidates = self._filter_rsa_keys(
                    self._client.get_keys(force_refresh=True), kid, alg
                )
        if candidates:
            return candidates
        if kid is not None:
            raise OIDCError("unknown_kid", "no JWKS key matches the token kid")
        raise OIDCError("unknown_kid", "no usable RSA signing key in JWKS")

    def _verify_rsa(self, alg: str, kid: str | None, signing_input: bytes, signature: bytes) -> None:
        hash_name, prefix_hex = _RSA_ALGORITHMS[alg]
        digest_prefix = bytes.fromhex(prefix_hex)
        digest = hashlib.new(hash_name, signing_input).digest()
        expected_tail = digest_prefix + digest
        candidates = self._candidate_rsa_keys(kid, alg)
        for n, e in candidates:
            key_len = (n.bit_length() + 7) // 8
            if len(signature) != key_len:
                continue
            s_int = int.from_bytes(signature, "big")
            if s_int <= 0 or s_int >= n:
                continue
            try:
                encoded = pow(s_int, e, n).to_bytes(key_len, "big")
            except (OverflowError, ValueError):  # pragma: no cover - defensive
                continue
            if len(encoded) != key_len or encoded[0] != 0x00 or encoded[1] != 0x01:
                continue
            index = 2
            while index < key_len and encoded[index] == 0xFF:
                index += 1
            if index - 2 < 8 or index >= key_len or encoded[index] != 0x00:
                continue
            if hmac.compare_digest(encoded[index + 1 :], expected_tail):
                return
        raise OIDCError("invalid_signature", "token signature verification failed")

    def _verify_hmac(self, alg: str, signing_input: bytes, signature: bytes) -> None:
        assert self._hmac_secret is not None
        expected = hmac.new(self._hmac_secret, signing_input, _HMAC_ALGORITHMS[alg]).digest()
        if not hmac.compare_digest(expected, signature):
            raise OIDCError("invalid_signature", "token signature verification failed")

    # -- claim verification ----------------------------------------------------

    def _verify_claims(
        self, payload: Mapping[str, Any], *, nonce: str | None, now: float | None
    ) -> dict[str, Any]:
        current = time.time() if now is None else float(now)
        iss = payload.get("iss")
        if not isinstance(iss, str) or iss != self.issuer:
            raise OIDCError("invalid_issuer", "token issuer does not match")
        raw_aud = payload.get("aud")
        if isinstance(raw_aud, str) and raw_aud:
            audiences = [raw_aud]
        elif (
            isinstance(raw_aud, list)
            and raw_aud
            and all(isinstance(a, str) and a for a in raw_aud)
        ):
            audiences = raw_aud
        else:
            raise OIDCError("invalid_audience", "token aud claim is missing or malformed")
        if not any(a in self.audience for a in audiences):
            raise OIDCError("invalid_audience", "token audience does not match")
        azp = payload.get("azp")
        if azp is not None:
            if not isinstance(azp, str) or azp not in self.audience:
                raise OIDCError("invalid_audience", "token azp does not match audience")
        elif len(audiences) > 1:
            raise OIDCError("invalid_audience", "azp is required when aud has multiple values")

        exp = payload.get("exp")
        if not _is_number(exp):
            raise OIDCError("invalid_claims", "exp claim must be a number")
        if current > float(exp) + self.leeway:
            raise OIDCError("token_expired", "token has expired")
        nbf = payload.get("nbf")
        if nbf is not None:
            if not _is_number(nbf):
                raise OIDCError("invalid_claims", "nbf claim must be a number")
            if current + self.leeway < float(nbf):
                raise OIDCError("token_not_yet_valid", "token is not valid yet")
        iat = payload.get("iat")
        if iat is not None:
            if not _is_number(iat):
                raise OIDCError("invalid_claims", "iat claim must be a number")
            if float(iat) > current + self.leeway:
                raise OIDCError("invalid_claims", "iat claim is in the future")
        sub = payload.get("sub")
        if not isinstance(sub, str) or not sub:
            raise OIDCError("invalid_claims", "sub claim must be a non-empty string")
        if nonce is not None:
            token_nonce = payload.get("nonce")
            if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, nonce):
                raise OIDCError("invalid_nonce", "token nonce does not match")
        for claim in self.required_claims:
            if claim not in payload:
                raise OIDCError("invalid_claims", f"missing required claim: {claim}")
            value = payload[claim]
            if value is None or value == "" or value == [] or value == {}:
                raise OIDCError("invalid_claims", f"required claim is empty: {claim}")
        return dict(payload)


# -- SSO gate ------------------------------------------------------------------


@dataclass(frozen=True)
class AuthDecision:
    """Outcome of authenticating one HTTP request."""

    allowed: bool
    status: int
    code: str
    detail: str = ""
    claims: dict[str, Any] | None = None
    identity_headers: tuple[tuple[str, str], ...] = ()
    user: dict[str, Any] | None = None


def _normalize_prefixes(values: Iterable[str], *, name: str) -> tuple[str, ...]:
    if isinstance(values, str):
        values = (values,)
    try:
        items = tuple(values)
    except TypeError as exc:
        raise ValueError(f"{name} must be a sequence of path strings") from exc
    for item in items:
        if not isinstance(item, str) or not item.startswith("/") or not item:
            raise ValueError(f"{name} entries must be path strings starting with '/'")
    return items


def _normalize_string_tuple(values: Iterable[str], *, name: str) -> tuple[str, ...]:
    if isinstance(values, str):
        values = (values,)
    try:
        items = tuple(values)
    except TypeError as exc:
        raise ValueError(f"{name} must be a sequence of strings") from exc
    if any(not isinstance(item, str) or not item for item in items):
        raise ValueError(f"{name} entries must be non-empty strings")
    return items


def _matches_prefix(path: str, prefix: str) -> bool:
    if prefix == "/":
        return path.startswith("/")
    base = prefix.rstrip("/")
    if not base:
        return True
    return path == base or path.startswith(base + "/")


def _header_safe(value: Any, *, limit: int = 512) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = _SAFE_HEADER_RE.sub("", value).strip()
    if not cleaned:
        return None
    return cleaned[:limit]


def _trace_id_from_headers(header_pairs: Sequence[tuple[str, str]]) -> str | None:
    for name, value in header_pairs:
        if name.lower() == "x-trace-id":
            candidate = value.strip()
            if _TRACE_ID_RE.fullmatch(candidate):
                return candidate
            return None
    return None


def _wsgi_env_key(header_name: str) -> str:
    return "HTTP_" + header_name.upper().replace("-", "_")


class SSOGate:
    """Shared SSO authentication and audit logic used by the ASGI and WSGI gates."""

    def __init__(
        self,
        verifier: OIDCVerifier,
        *,
        protected_prefixes: Sequence[str] | str = ("/",),
        public_prefixes: Sequence[str] | str = (),
        allowed_groups: Sequence[str] | str = (),
        group_claim: str = "groups",
        nonce: str | None = None,
        audit_path: str | Path | None = None,
        audit_max_bytes: int | None = 10_000_000,
        audit_backup_count: int = 3,
        audit_failure_policy: str = "drop",
        audit_on_error: Callable[[Exception], None] | None = None,
        audit_chain: bool = False,
    ) -> None:
        if not isinstance(verifier, OIDCVerifier):
            raise TypeError("verifier must be an OIDCVerifier")
        self.verifier = verifier
        self.protected_prefixes = _normalize_prefixes(
            protected_prefixes, name="protected_prefixes"
        )
        if not self.protected_prefixes:
            raise ValueError("protected_prefixes must contain at least one prefix")
        self.public_prefixes = _normalize_prefixes(public_prefixes, name="public_prefixes")
        self.allowed_groups = _normalize_string_tuple(allowed_groups, name="allowed_groups")
        if not isinstance(group_claim, str) or not group_claim.strip():
            raise ValueError("group_claim must be a non-empty string")
        self.group_claim = group_claim
        if nonce is not None and (not isinstance(nonce, str) or not nonce):
            raise ValueError("nonce must be a non-empty string or None")
        self.nonce = nonce
        self.audit = AuditLogger(
            audit_path,
            max_bytes=audit_max_bytes,
            backup_count=audit_backup_count,
            failure_policy=audit_failure_policy,
            on_error=audit_on_error,
            hash_chain=audit_chain,
        )

    def is_protected(self, path: str) -> bool:
        path = path or "/"
        if any(_matches_prefix(path, prefix) for prefix in self.public_prefixes):
            return False
        return any(_matches_prefix(path, prefix) for prefix in self.protected_prefixes)

    def groups_from_claims(self, claims: Mapping[str, Any]) -> tuple[str, ...]:
        value = claims.get(self.group_claim)
        if isinstance(value, str):
            return (value,) if value else ()
        if isinstance(value, (list, tuple)):
            return tuple(item for item in value if isinstance(item, str) and item)
        return ()

    def deny_headers(self, decision: AuthDecision) -> list[tuple[str, str]]:
        headers = [("Content-Type", "application/json; charset=utf-8")]
        headers.append(("Cache-Control", "no-store"))
        if decision.status == 401:
            if decision.code in {"missing_token", "invalid_scheme"}:
                challenge = 'Bearer realm="rag-guard"'
            else:
                challenge = (
                    'Bearer realm="rag-guard", error="invalid_token", '
                    f'error_description="{decision.code}"'
                )
            headers.append(("WWW-Authenticate", challenge))
        elif decision.status == 403:
            headers.append(
                ("WWW-Authenticate", 'Bearer realm="rag-guard", error="insufficient_scope"')
            )
        return headers

    @staticmethod
    def deny_body(decision: AuthDecision) -> bytes:
        payload = {"error": decision.code, "detail": decision.detail or decision.code}
        return json.dumps(payload, ensure_ascii=False).encode("utf-8")

    def authenticate(self, path: str, header_pairs: Sequence[tuple[str, str]]) -> AuthDecision:
        """Authenticate one HTTP request from its path and header pairs."""

        path = path or "/"
        if not self.is_protected(path):
            return AuthDecision(allowed=True, status=200, code="public")
        trace_id = _trace_id_from_headers(header_pairs)
        auth_values = [value for name, value in header_pairs if name.lower() == "authorization"]
        if not auth_values:
            return self._deny(path, trace_id, 401, "missing_token", "Authorization header is required")
        if len(auth_values) > 1:
            return self._deny(path, trace_id, 401, "invalid_scheme", "multiple Authorization headers")
        raw = auth_values[0].strip()
        scheme, separator, rest = raw.partition(" ")
        token = rest.strip()
        if not separator or scheme.lower() != "bearer":
            return self._deny(path, trace_id, 401, "invalid_scheme", "Bearer scheme is required")
        if not token or any(ch.isspace() for ch in token):
            return self._deny(path, trace_id, 401, "malformed_token", "bearer token is malformed")
        try:
            claims = self.verifier.verify(token, nonce=self.nonce)
        except OIDCError as exc:
            status = 503 if exc.code in {"jwks_unavailable", "invalid_jwks"} else 401
            return self._deny(path, trace_id, status, exc.code, str(exc))
        subject = claims.get("sub")
        subject_text = subject if isinstance(subject, str) else ""
        groups = self.groups_from_claims(claims)
        if self.allowed_groups and not any(group in self.allowed_groups for group in groups):
            return self._deny(
                path,
                trace_id,
                403,
                "group_forbidden",
                "authenticated subject is not a member of an allowed group",
                subject=subject_text,
            )
        headers: list[tuple[str, str]] = []
        safe_subject = _header_safe(subject_text)
        if safe_subject is not None:
            headers.append((SSO_SUBJECT_HEADER, safe_subject))
        safe_email = _header_safe(claims.get("email"))
        if safe_email is not None:
            headers.append((SSO_EMAIL_HEADER, safe_email))
        safe_groups = _header_safe(",".join(groups))
        if safe_groups is not None:
            headers.append((SSO_GROUPS_HEADER, safe_groups))
        user = {
            "subject": subject_text,
            "email": claims.get("email") if isinstance(claims.get("email"), str) else None,
            "groups": list(groups),
            "claims": dict(claims),
        }
        self._audit(
            path,
            trace_id,
            decision="allow",
            code="ok",
            subject=subject_text,
        )
        return AuthDecision(
            allowed=True,
            status=200,
            code="ok",
            claims=claims,
            identity_headers=tuple(headers),
            user=user,
        )

    def _deny(
        self,
        path: str,
        trace_id: str | None,
        status: int,
        code: str,
        detail: str,
        *,
        subject: str | None = None,
    ) -> AuthDecision:
        self._audit(path, trace_id, decision="deny", code=code, subject=subject)
        return AuthDecision(allowed=False, status=status, code=code, detail=detail)

    def _audit(
        self,
        path: str,
        trace_id: str | None,
        *,
        decision: str,
        code: str,
        subject: str | None = None,
    ) -> None:
        event: dict[str, Any] = {
            "event": "sso_auth",
            "decision": decision,
            "path": path[:512],
            "code": code,
        }
        if subject:
            event["subject"] = subject[:256]
        if trace_id:
            event["trace_id"] = trace_id
        self.audit.log(event)


class SSOGateMiddleware:
    """ASGI middleware that gates HTTP requests behind OIDC bearer tokens."""

    def __init__(
        self,
        app: Callable[..., Any],
        verifier: OIDCVerifier,
        *,
        protected_prefixes: Sequence[str] | str = ("/",),
        public_prefixes: Sequence[str] | str = (),
        allowed_groups: Sequence[str] | str = (),
        group_claim: str = "groups",
        nonce: str | None = None,
        audit_path: str | Path | None = None,
        audit_max_bytes: int | None = 10_000_000,
        audit_backup_count: int = 3,
        audit_failure_policy: str = "drop",
        audit_on_error: Callable[[Exception], None] | None = None,
        audit_chain: bool = False,
    ) -> None:
        self.app = app
        self.gate = SSOGate(
            verifier,
            protected_prefixes=protected_prefixes,
            public_prefixes=public_prefixes,
            allowed_groups=allowed_groups,
            group_claim=group_claim,
            nonce=nonce,
            audit_path=audit_path,
            audit_max_bytes=audit_max_bytes,
            audit_backup_count=audit_backup_count,
            audit_failure_policy=audit_failure_policy,
            audit_on_error=audit_on_error,
            audit_chain=audit_chain,
        )

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "/") or "/"
        raw_headers = scope.get("headers") or []
        header_pairs = [
            (
                key.decode("latin-1").lower() if isinstance(key, bytes) else str(key).lower(),
                value.decode("latin-1") if isinstance(value, bytes) else str(value),
            )
            for key, value in raw_headers
        ]
        decision = self.gate.authenticate(path, header_pairs)
        if not decision.allowed:
            body = self.gate.deny_body(decision)
            headers = self.gate.deny_headers(decision)
            headers.append(("Content-Length", str(len(body))))
            encoded_headers = [
                (name.lower().encode("latin-1"), value.encode("latin-1"))
                for name, value in headers
            ]
            await send({"type": "http.response.start", "status": decision.status, "headers": encoded_headers})
            await send({"type": "http.response.body", "body": body})
            return
        retained = [
            (key, value)
            for key, value in raw_headers
            if (key.decode("latin-1") if isinstance(key, bytes) else str(key)).lower()
            not in _IDENTITY_HEADERS
        ]
        for name, value in decision.identity_headers:
            retained.append((name.lower().encode("latin-1"), value.encode("latin-1")))
        new_scope = dict(scope)
        new_scope["headers"] = retained
        if decision.user is not None:
            new_scope["rag_guard.sso"] = decision.user
        await self.app(new_scope, receive, send)


class SSOGateWSGIMiddleware:
    """WSGI middleware that gates HTTP requests behind OIDC bearer tokens."""

    def __init__(
        self,
        app: Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]],
        verifier: OIDCVerifier,
        *,
        protected_prefixes: Sequence[str] | str = ("/",),
        public_prefixes: Sequence[str] | str = (),
        allowed_groups: Sequence[str] | str = (),
        group_claim: str = "groups",
        nonce: str | None = None,
        audit_path: str | Path | None = None,
        audit_max_bytes: int | None = 10_000_000,
        audit_backup_count: int = 3,
        audit_failure_policy: str = "drop",
        audit_on_error: Callable[[Exception], None] | None = None,
        audit_chain: bool = False,
    ) -> None:
        self.app = app
        self.gate = SSOGate(
            verifier,
            protected_prefixes=protected_prefixes,
            public_prefixes=public_prefixes,
            allowed_groups=allowed_groups,
            group_claim=group_claim,
            nonce=nonce,
            audit_path=audit_path,
            audit_max_bytes=audit_max_bytes,
            audit_backup_count=audit_backup_count,
            audit_failure_policy=audit_failure_policy,
            audit_on_error=audit_on_error,
            audit_chain=audit_chain,
        )

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        path = environ.get("PATH_INFO", "/") or "/"
        header_pairs: list[tuple[str, str]] = []
        authorization = environ.get("HTTP_AUTHORIZATION")
        if authorization is not None:
            header_pairs.append(("authorization", str(authorization)))
        trace_id = environ.get("HTTP_X_TRACE_ID")
        if trace_id is not None:
            header_pairs.append(("x-trace-id", str(trace_id)))
        decision = self.gate.authenticate(path, header_pairs)
        if not decision.allowed:
            body = self.gate.deny_body(decision)
            headers = self.gate.deny_headers(decision)
            headers.append(("Content-Length", str(len(body))))
            reason = {401: "Unauthorized", 403: "Forbidden", 503: "Service Unavailable"}.get(
                decision.status, "Unauthorized"
            )
            start_response(f"{decision.status} {reason}", headers)
            return [body]
        for name in _IDENTITY_HEADERS:
            environ.pop(_wsgi_env_key(name), None)
        for name, value in decision.identity_headers:
            environ[_wsgi_env_key(name)] = value
        if decision.user is not None:
            environ["rag_guard.sso"] = decision.user
        return self.app(environ, start_response)