from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

from ed25519_receipt_verifier import (
    canonical_json_bytes,
    jcs_serialize,
    parse_ed25519_jwks,
    verify_receipt_envelope,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
SAMPLE_JWKS = json.loads((FIXTURES / "sample-jwks.json").read_text(encoding="utf-8"))
SAMPLE_RECEIPT = json.loads((FIXTURES / "sample-receipt.json").read_text(encoding="utf-8"))


def test_verifies_synthetic_receipt_offline() -> None:
    keyring = parse_ed25519_jwks(SAMPLE_JWKS)
    res = verify_receipt_envelope(SAMPLE_RECEIPT, keyring)
    assert res["valid"] is True
    assert res["payload_sha256_match"] is True
    assert res["signature_valid"] is True
    assert res["issuer_trusted"] is True
    assert res["reason"] is None
    assert res["kid"] == "synthetic-demo-ed25519-2026-12"


def test_detects_tampered_payload() -> None:
    keyring = parse_ed25519_jwks(SAMPLE_JWKS)
    tampered = copy.deepcopy(SAMPLE_RECEIPT)
    tampered["payload"]["metrics"][0]["value"] = "999999999"
    res = verify_receipt_envelope(tampered, keyring)
    assert res["valid"] is False
    assert res["payload_sha256_match"] is False
    assert res["reason"] == "payload_sha256_mismatch"


def test_detects_tampered_signature() -> None:
    keyring = parse_ed25519_jwks(SAMPLE_JWKS)
    tampered = copy.deepcopy(SAMPLE_RECEIPT)
    raw_sig = bytearray(base64.urlsafe_b64decode(tampered["signature"]["sig_b64u"] + "=="))
    raw_sig[0] ^= 0xFF
    tampered["signature"]["sig_b64u"] = base64.urlsafe_b64encode(bytes(raw_sig)).decode("ascii").rstrip("=")
    res = verify_receipt_envelope(tampered, keyring)
    assert res["valid"] is False
    assert res["payload_sha256_match"] is True
    assert res["signature_valid"] is False
    assert res["reason"] == "invalid_signature"


def test_rejects_unknown_signing_key() -> None:
    keyring = parse_ed25519_jwks(SAMPLE_JWKS)
    other = copy.deepcopy(SAMPLE_RECEIPT)
    other["signature"]["kid"] = "missing-kid"
    res = verify_receipt_envelope(other, keyring)
    assert res["valid"] is False
    assert res["reason"] == "unknown_signing_key"


def test_jcs_utf16_sort_and_number_parity() -> None:
    obj = {"\U0001f600": 1, "\ue000": 2, "b": -0.0, "a": 1.0}
    assert jcs_serialize(obj) == '{"a":1,"b":0,"\U0001f600":1,"\ue000":2}'
    assert canonical_json_bytes(obj).decode("utf-8") == '{"a":1,"b":0,"\U0001f600":1,"\ue000":2}'


def test_mldsa65_and_es384_verification_and_alg_confusion_guard() -> None:
    import hashlib
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    payload = {"version": "cr.verification_receipt.v1", "ebitda": "4250000", "dscr": None}
    canonical = canonical_json_bytes(payload)
    sha = hashlib.sha256(canonical).hexdigest()

    pq_sk = MLDSA65PrivateKey.generate()
    pq_pub = base64.urlsafe_b64encode(
        pq_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii").rstrip("=")
    pq_sig = base64.urlsafe_b64encode(pq_sk.sign(canonical)).decode("ascii").rstrip("=")

    p384_sk = ec.generate_private_key(ec.SECP384R1())
    nums = p384_sk.public_key().public_numbers()
    r_val, s_val = decode_dss_signature(p384_sk.sign(canonical, ec.ECDSA(hashes.SHA384())))
    p384_sig = base64.urlsafe_b64encode(r_val.to_bytes(48, "big") + s_val.to_bytes(48, "big")).decode("ascii").rstrip("=")

    keyring = parse_ed25519_jwks({
        "keys": [
            {"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq-1", "pub": pq_pub, "use": "sig"},
            {
                "kty": "EC",
                "crv": "P-384",
                "kid": "ec-1",
                "x": base64.urlsafe_b64encode(nums.x.to_bytes(48, "big")).decode("ascii").rstrip("="),
                "y": base64.urlsafe_b64encode(nums.y.to_bytes(48, "big")).decode("ascii").rstrip("="),
                "alg": "ES384",
                "use": "sig",
            },
        ]
    })

    pq_env = {"payload": payload, "payload_sha256": sha, "signature": {"alg": "ML-DSA-65", "kid": "pq-1", "sig_b64u": pq_sig}}
    assert verify_receipt_envelope(pq_env, keyring)["valid"] is True

    ec_env = {"payload": payload, "payload_sha256": sha, "signature": {"alg": "ES384", "kid": "ec-1", "sig_b64u": p384_sig}}
    assert verify_receipt_envelope(ec_env, keyring)["valid"] is True

    confused = copy.deepcopy(pq_env)
    confused["signature"]["alg"] = "EdDSA"
    res = verify_receipt_envelope(confused, keyring)
    assert res["valid"] is False
    assert res["reason"] == "signature_algorithm_mismatch"
