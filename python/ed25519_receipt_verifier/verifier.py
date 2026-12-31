"""Offline RFC 8785 (JCS) + ML-DSA-65 / ES384 / legacy Ed25519 receipt verifier."""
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
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
except ImportError:  # pragma: no cover - fallback for cryptography < 45
    MLDSA65PublicKey = None  # type: ignore[assignment,misc]

from .jcs import canonical_json_bytes

DEFAULT_JWKS_URI = "https://capitalrefinery.com/app/api/.well-known/jwks.json"
SIGNATURE_ALG = "EdDSA"
ES384_ALG = "ES384"
ML_DSA_65_ALG = "ML-DSA-65"
SUPPORTED_SIGNATURE_ALGS = frozenset({SIGNATURE_ALG, ES384_ALG, ML_DSA_65_ALG})

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ML_DSA_65_PUB_BYTES = 1952
_ML_DSA_65_SIG_BYTES = 3309
_ES384_COORD_BYTES = 48
_ES384_SIG_BYTES = 96
_ED25519_PUB_BYTES = 32
_ED25519_SIG_BYTES = 64


def _b64u_decode_strict(raw: str) -> bytes:
    if not isinstance(raw, str) or not _B64U_RE.fullmatch(raw):
        raise ValueError("Invalid base64url encoding")
    pad = "=" * ((4 - len(raw) % 4) % 4)
    decoded = base64.urlsafe_b64decode((raw + pad).encode("ascii"))
    roundtrip = base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=")
    if roundtrip != raw:
        raise ValueError("Non-canonical base64url encoding")
    return decoded


def _key_alg(pub_key: Any) -> str | None:
    if MLDSA65PublicKey is not None and isinstance(pub_key, MLDSA65PublicKey):
        return ML_DSA_65_ALG
    if isinstance(pub_key, ec.EllipticCurvePublicKey) and isinstance(pub_key.curve, ec.SECP384R1):
        return ES384_ALG
    if isinstance(pub_key, Ed25519PublicKey):
        return SIGNATURE_ALG
    return None


def parse_jwks(jwks: Any) -> dict[str, Any]:
    """Parse ML-DSA-65 (AKP), NIST P-384 (EC), and legacy Ed25519 (OKP) JWKs."""
    if not isinstance(jwks, Mapping) or not isinstance(jwks.get("keys"), list):
        raise ValueError("Invalid JWKS document: missing keys array")
    keyring: dict[str, Any] = {}
    for jwk in jwks["keys"]:
        if not isinstance(jwk, Mapping) or not isinstance(jwk.get("kid"), str) or not jwk["kid"].strip():
            continue
        kid = jwk["kid"]
        kty = jwk.get("kty")
        try:
            if kty == "AKP" and jwk.get("alg") == ML_DSA_65_ALG and isinstance(jwk.get("pub"), str):
                if MLDSA65PublicKey is None:
                    continue
                raw_pub = _b64u_decode_strict(jwk["pub"])
                if len(raw_pub) != _ML_DSA_65_PUB_BYTES:
                    continue
                keyring[kid] = MLDSA65PublicKey.from_public_bytes(raw_pub)
            elif (
                kty == "EC"
                and jwk.get("crv") == "P-384"
                and isinstance(jwk.get("x"), str)
                and isinstance(jwk.get("y"), str)
            ):
                x_bytes = _b64u_decode_strict(jwk["x"])
                y_bytes = _b64u_decode_strict(jwk["y"])
                if len(x_bytes) != _ES384_COORD_BYTES or len(y_bytes) != _ES384_COORD_BYTES:
                    continue
                keyring[kid] = ec.EllipticCurvePublicNumbers(
                    int.from_bytes(x_bytes, "big"),
                    int.from_bytes(y_bytes, "big"),
                    ec.SECP384R1(),
                ).public_key()
            elif kty == "OKP" and jwk.get("crv") == "Ed25519" and isinstance(jwk.get("x"), str):
                raw_pub = _b64u_decode_strict(jwk["x"])
                if len(raw_pub) != _ED25519_PUB_BYTES:
                    continue
                keyring[kid] = Ed25519PublicKey.from_public_bytes(raw_pub)
        except Exception:
            continue
    return keyring


parse_ed25519_jwks = parse_jwks


def fetch_jwks(jwks_uri: str = DEFAULT_JWKS_URI, *, timeout: float = 10.0) -> dict[str, Any]:
    req = urllib.request.Request(
        jwks_uri,
        headers={"Accept": "application/json", "User-Agent": "ed25519-financial-receipt-verifier/2.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return parse_jwks(data)


fetch_ed25519_jwks = fetch_jwks


def verify_receipt_envelope(
    envelope: Any,
    trusted_public_keys: Mapping[str, Any],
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
    if alg not in SUPPORTED_SIGNATURE_ALGS or not kid or not isinstance(sig_b64u, str):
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

    expected_key_alg = _key_alg(pub_key)
    if expected_key_alg != alg:
        return {
            "valid": False,
            "payload_sha256_match": sha_match,
            "signature_valid": False,
            "kid": kid,
            "issuer_trusted": False,
            "computed_payload_sha256": computed_sha,
            "reason": "signature_algorithm_mismatch",
        }

    expected_sig_len = (
        _ML_DSA_65_SIG_BYTES
        if alg == ML_DSA_65_ALG
        else (_ES384_SIG_BYTES if alg == ES384_ALG else _ED25519_SIG_BYTES)
    )
    sig_encoding_error = False
    try:
        sig_bytes = _b64u_decode_strict(sig_b64u)
        if len(sig_bytes) != expected_sig_len:
            sig_encoding_error = True
            sig_valid = False
        elif alg == ES384_ALG:
            r_val = int.from_bytes(sig_bytes[:_ES384_COORD_BYTES], "big")
            s_val = int.from_bytes(sig_bytes[_ES384_COORD_BYTES:], "big")
            der_sig = encode_dss_signature(r_val, s_val)
            pub_key.verify(der_sig, canonical_bytes, ec.ECDSA(hashes.SHA384()))
            sig_valid = True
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
        "alg": alg,
        "kid": kid,
        "issuer_trusted": valid,
        "computed_payload_sha256": computed_sha,
        "reason": reason,
    }
