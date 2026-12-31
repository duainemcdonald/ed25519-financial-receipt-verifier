# ed25519-financial-receipt-verifier

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node >= 20](https://img.shields.io/badge/Node-%3E%3D20%20(zero%20deps)-0f172a)](./js/verifier.mjs)
[![Python >= 3.10](https://img.shields.io/badge/Python-%3E%3D3.10-15803d)](./python/ed25519_receipt_verifier/verifier.py)

**Offline post-quantum cryptographic verifier for RFC 8785 (JCS) + NIST FIPS 204 `ML-DSA-65`, `ES384` (P-384), and historical `Ed25519` (`EdDSA`) financial provenance receipts against JWKS endpoints.**

> **v2.0.0 (Dec 2026 Post-Quantum Upgrade):** Following NIST's Dec 30, 2026 deprecation of Ed25519 and P-256, v2 adds native zero-dependency **NIST FIPS 204 `ML-DSA-65`** (`kty: "AKP"`) and **`ES384` (P-384)** verification with strict algorithm-to-key binding while preserving byte-stable verification of all historical `Ed25519` receipts.

Built by [Capital Refinery](https://capitalrefinery.com/trust) so investment committees, credit desks, auditors, borrowers, and limited partners can verify signed financial provenance receipts completely offline—without calling a vendor API, sharing confidential documents, or trusting screenshots.

---

## Why Offline Verification?

When a financial underwriting or covenant-compliance pack is exported or queried over [Remote MCP](https://capitalrefinery.com/integrations/claude), a signed receipt pins the exact served facts, workbook cell / PDF page locators, typed missing-data refusals, and run IDs to a cryptographic signature:

1. **Canonicalize** `envelope.payload` to UTF-8 bytes via **RFC 8785 (JSON Canonicalization Scheme — JCS)** (UTF-16 code-unit key sorting, ECMAScript number formatting, zero insignificant whitespace).
2. **Hash** the canonical bytes with **SHA-256** and constant-time compare against `envelope.payload_sha256`.
3. **Verify** the detached cryptographic signature (`envelope.signature.sig_b64u`) over the canonical bytes against the public key matching `envelope.signature.kid` in the issuer's JWKS document (`ML-DSA-65` AKP JWK, `ES384` P-384 EC JWK, or historical `Ed25519` OKP JWK; for Capital Refinery: `https://capitalrefinery.com/app/api/.well-known/jwks.json`), enforcing strict algorithm-to-key binding.

---

## Quick Start

### Node.js (Zero npm dependencies — Node 20+)

```bash
# Verify against a local JWKS file (completely air-gapped)
node bin/verify-receipt.mjs fixtures/sample-receipt.json --jwks-file fixtures/sample-jwks.json

# Verify against Capital Refinery's live production JWKS endpoint
node bin/verify-receipt.mjs path/to/receipt.json \
  --jwks-url https://capitalrefinery.com/app/api/.well-known/jwks.json
```

Programmatic usage:

```js
import { fetchEd25519Jwks, verifyReceiptEnvelope } from "./js/verifier.mjs";

const keyring = await fetchEd25519Jwks("https://capitalrefinery.com/app/api/.well-known/jwks.json");
const result = verifyReceiptEnvelope(receiptEnvelope, keyring);
console.log(result);
// { valid: true, payload_sha256_match: true, signature_valid: true, kid: "...", issuer_trusted: true, reason: null }
```

### Python (Python 3.10+)

```bash
pip install -e .

# Air-gapped verification against a local JWKS
verify-financial-receipt-py fixtures/sample-receipt.json --jwks-file fixtures/sample-jwks.json

# Live JWKS verification
verify-financial-receipt-py path/to/receipt.json \
  --jwks-url https://capitalrefinery.com/app/api/.well-known/jwks.json
```

---

## Envelope Specification

```json
{
  "payload": {
    "receipt_version": "cr.verification_receipt.v1",
    "issuer": "https://capitalrefinery.com",
    "jwks_uri": "https://capitalrefinery.com/app/api/.well-known/jwks.json",
    "receipt_id": "rcpt_synthetic_001",
    "publication_state": "published",
    "metrics": [
      {
        "key": "ltm_revenue",
        "value": "228400000",
        "currency": "USD",
        "source_locator": "Financials-Q1-2026.xlsx::Income Statement!F2"
      },
      {
        "key": "dscr",
        "value": null,
        "refusal_code": "derivation_input_not_stated"
      }
    ]
  },
  "payload_sha256": "<64-char lowercase hex sha256 of RFC 8785 canonical JSON bytes>",
  "signature": {
    "alg": "EdDSA",
    "kid": "<signing key id from JWKS>",
    "sig_b64u": "<unpadded base64url 64-byte Ed25519 signature>"
  }
}
```

### Failure Reason Codes

| `reason` | Meaning |
|---|---|
| `null` (`valid: true`) | Both `payload_sha256` and the Ed25519 signature verified cleanly. |
| `invalid_envelope_structure` | Root JSON is not an object. |
| `missing_envelope_fields` | Missing `payload`, `payload_sha256`, or `signature`. |
| `invalid_signature_metadata` | `alg !== "EdDSA"`, missing `kid`, or non-string `sig_b64u`. |
| `non_canonical_payload` | Payload contains non-finite numbers, unsafe integers, or exceeds depth 128. |
| `verification_keyring_unavailable` | No trusted Ed25519 keys loaded from JWKS. |
| `unknown_signing_key` | `signature.kid` is not present in the trusted JWKS keyring. |
| `signature_algorithm_mismatch` | `signature.alg` does not match the key type bound to `signature.kid` (algorithm-confusion guard). |
| `payload_sha256_mismatch` | Payload bytes were modified after signing. |
| `invalid_signature_encoding` | `sig_b64u` is not canonical unpadded base64url of 64 bytes. |
| `invalid_signature` | Ed25519 verification failed for the canonical payload bytes. |

---

## Live Capital Refinery Public Discovery Endpoints

- **JWKS (OKP Ed25519 public keys):** `https://capitalrefinery.com/app/api/.well-known/jwks.json`
- **MCP & Agent Discovery:** `https://capitalrefinery.com/.well-known/mcp.json`
- **Remote MCP Manifest (11 read-only tools):** `https://capitalrefinery.com/api/mcp/v1/manifest`
- **Trust & Architecture:** [capitalrefinery.com/trust](https://capitalrefinery.com/trust) · [Sample Verified Artifacts](https://capitalrefinery.com/proof) · [Claude & ChatGPT MCP Docs](https://capitalrefinery.com/integrations/claude)

---

## Running Tests

```bash
# Node.js tests (zero dependencies)
npm test

# Python tests
PYTHONPATH=python pytest -q
```

MIT Licensed — free for funds, lenders, auditors, advisors, and engineers to embed into any diligence or compliance pipeline.
