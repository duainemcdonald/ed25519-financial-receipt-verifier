"""Offline RFC 8785 (JCS) + Ed25519 verifier for separated financial provenance receipts."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import urllib.request
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .jcs import canonical_json_bytes

DEFAULT_JWKS_URI = "https://capitalrefinery.com/app/api/.well-known/jwks.json"
SIGNATURE_ALG = "EdDSA"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _b64u_decode_strict(raw: str) -> bytes:
    if not isinstance(raw, str) or not _B64U_RE.fullmatch(raw):
        raise ValueError("Invalid base64url encoding")
    pad = "=" * ((4 - len(raw) % 4) % 4)
    decoded = base64.urlsafe_b64decode((raw + pad).encode("ascii"))
    roundtrip = base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=")
    if roundtrip != raw:
        raise ValueError("Non-canonical base64url encoding")
    return decoded


def parse_ed25519_jwks(jwks: Any) -> dict[str, Ed25519PublicKey]:
    if not isinstance(jwks, Mapping) or not isinstance(jwks.get("keys"), list):
        raise ValueError("Invalid JWKS document: missing keys array")
    keyring: dict[str, Ed25519PublicKey] = {}
    for jwk in jwks["keys"]:
        if (
            not isinstance(jwk, Mapping)
            or jwk.get("kty") != "OKP"
            or jwk.get("crv") != "Ed25519"
            or not isinstance(jwk.get("kid"), str)
            or not isinstance(jwk.get("x"), str)
        ):
            continue
        raw_pub = _b64u_decode_strict(jwk["x"])
        if len(raw_pub) != 32:
            continue
        keyring[jwk["kid"]] = Ed25519PublicKey.from_public_bytes(raw_pub)
    return keyring


def fetch_ed25519_jwks(jwks_uri: str = DEFAULT_JWKS_URI, *, timeout: float = 10.0) -> dict[str, Ed25519PublicKey]:
    req = urllib.request.Request(jwks_uri, headers={"Accept": "application/json", "User-Agent": "ed25519-financial-receipt-verifier/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return parse_ed25519_jwks(data)


def verify_receipt_envelope(
    envelope: Any,
    trusted_public_keys: Mapping[str, Ed25519PublicKey],
) -> dict[str, Any]:
    if not isinstance(envelope, Mapping):
        return {
            "valid": False,
            "payload_sha256_match": False,
            "signature_valid": False,
            "kid": None,
            "issuer_trusted": False,
            "reason": "invalid_envelope_structure",
        }

    payload = envelope.get("payload")
    claimed_sha = envelope.get("payload_sha256")
    sig_block = envelope.get("signature")
    if (
        not isinstance(payload, Mapping)
        or not isinstance(claimed_sha, str)
        or not isinstance(sig_block, Mapping)
    ):
        return {
            "valid": False,
            "payload_sha256_match": False,
            "signature_valid": False,
            "kid": None,
            "issuer_trusted": False,
            "reason": "missing_envelope_fields",
        }

    alg = sig_block.get("alg")
    kid = sig_block.get("kid") if isinstance(sig_block.get("kid"), str) else None
    sig_b64u = sig_block.get("sig_b64u")
    if alg != SIGNATURE_ALG or not kid or not isinstance(sig_b64u, str):
        return {
            "valid": False,
            "payload_sha256_match": False,
            "signature_valid": False,
            "kid": kid,
            "issuer_trusted": False,
            "reason": "invalid_signature_metadata",
        }

    try:
        canonical_bytes = canonical_json_bytes(payload)
    except (TypeError, ValueError, RecursionError):
        return {
            "valid": False,
            "payload_sha256_match": False,
            "signature_valid": False,
            "kid": kid,
            "issuer_trusted": False,
            "reason": "non_canonical_payload",
        }

    computed_sha = hashlib.sha256(canonical_bytes).hexdigest()
    norm_claimed = claimed_sha.strip().lower()
    sha_match = bool(
        norm_claimed.isascii()
        and _SHA256_HEX_RE.fullmatch(norm_claimed) is not None
        and hmac.compare_digest(computed_sha, norm_claimed)
    )

    if not trusted_public_keys:
        return {
            "valid": False,
            "payload_sha256_match": sha_match,
            "signature_valid": False,
            "kid": kid,
            "issuer_trusted": False,
            "computed_payload_sha256": computed_sha,
            "reason": "verification_keyring_unavailable",
        }

    pub_key = trusted_public_keys.get(kid)
    if pub_key is None:
        return {
            "valid": False,
            "payload_sha256_match": sha_match,
            "signature_valid": False,
            "kid": kid,
            "issuer_trusted": False,
            "computed_payload_sha256": computed_sha,
            "reason": "unknown_signing_key",
        }

    sig_encoding_error = False
    try:
        sig_bytes = _b64u_decode_strict(sig_b64u)
        if len(sig_bytes) != 64:
            sig_encoding_error = True
            sig_valid = False
        else:
            pub_key.verify(sig_bytes, canonical_bytes)
            sig_valid = True
    except (UnicodeError, binascii.Error, TypeError, ValueError):
        sig_encoding_error = True
        sig_valid = False
    except InvalidSignature:
        sig_valid = False

    valid = bool(sha_match and sig_valid)
    if valid:
        reason = None
    elif not sha_match:
        reason = "payload_sha256_mismatch"
    elif sig_encoding_error:
        reason = "invalid_signature_encoding"
    else:
        reason = "invalid_signature"

    return {
        "valid": valid,
        "payload_sha256_match": sha_match,
        "signature_valid": sig_valid,
        "kid": kid,
        "issuer_trusted": valid,
        "computed_payload_sha256": computed_sha,
        "reason": reason,
    }
