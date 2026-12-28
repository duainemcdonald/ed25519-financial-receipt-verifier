/**
 * Offline RFC 8785 (JCS) + Ed25519 verification for separated financial provenance receipts.
 * Zero external npm dependencies — uses Node's built-in `node:crypto` OKP Ed25519 support.
 */
import crypto from "node:crypto";
import { canonicalJsonBytes } from "./jcs.mjs";

export const DEFAULT_JWKS_URI = "https://capitalrefinery.com/app/api/.well-known/jwks.json";
export const SIGNATURE_ALG = "EdDSA";
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * Parse an RFC 7517 JWKS object into a Map<kid, KeyObject> of Ed25519 public keys.
 */
export function parseEd25519Jwks(jwks) {
  if (!jwks || !Array.isArray(jwks.keys)) {
    throw new Error("Invalid JWKS document: missing keys array");
  }
  const keyring = new Map();
  for (const jwk of jwks.keys) {
    if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.kid !== "string" || typeof jwk.x !== "string") {
      continue;
    }
    const pubKey = crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: jwk.x },
      format: "jwk",
    });
    keyring.set(jwk.kid, pubKey);
  }
  return keyring;
}

/**
 * Fetch and parse a remote RFC 7517 JWKS document.
 */
export async function fetchEd25519Jwks(jwksUri = DEFAULT_JWKS_URI) {
  const res = await fetch(jwksUri, {
    headers: { accept: "application/json" },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch JWKS (${res.status} ${res.statusText}): ${jwksUri}`);
  }
  const jwks = await res.json();
  return parseEd25519Jwks(jwks);
}

function decodeBase64UrlStrict(input) {
  if (typeof input !== "string" || !/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error("Invalid base64url encoding");
  }
  const padLen = (4 - (input.length % 4)) % 4;
  const padded = input + "=".repeat(padLen);
  const buf = Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  const roundtrip = buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  if (roundtrip !== input) {
    throw new Error("Non-canonical base64url encoding");
  }
  return buf;
}

/**
 * Cryptographically verify a separated verification receipt envelope offline.
 *
 * Envelope shape:
 * {
 *   "payload": { ... },
 *   "payload_sha256": "<64-char lowercase hex sha256 of RFC 8785 UTF-8 bytes>",
 *   "signature": { "alg": "EdDSA", "kid": "<key id>", "sig_b64u": "<unpadded base64url Ed25519 sig>" }
 * }
 */
export function verifyReceiptEnvelope(envelope, keyring) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return {
      valid: false,
      payload_sha256_match: false,
      signature_valid: false,
      kid: null,
      issuer_trusted: false,
      reason: "invalid_envelope_structure",
    };
  }

  const { payload, payload_sha256: claimedSha, signature: sigBlock } = envelope;
  if (
    !payload || typeof payload !== "object" || Array.isArray(payload) ||
    typeof claimedSha !== "string" ||
    !sigBlock || typeof sigBlock !== "object" || Array.isArray(sigBlock)
  ) {
    return {
      valid: false,
      payload_sha256_match: false,
      signature_valid: false,
      kid: null,
      issuer_trusted: false,
      reason: "missing_envelope_fields",
    };
  }

  const alg = sigBlock.alg;
  const kid = typeof sigBlock.kid === "string" ? sigBlock.kid : null;
  const sigB64u = sigBlock.sig_b64u;
  if (alg !== SIGNATURE_ALG || !kid || typeof sigB64u !== "string") {
    return {
      valid: false,
      payload_sha256_match: false,
      signature_valid: false,
      kid,
      issuer_trusted: false,
      reason: "invalid_signature_metadata",
    };
  }

  let canonicalBytes;
  try {
    canonicalBytes = canonicalJsonBytes(payload);
  } catch {
    return {
      valid: false,
      payload_sha256_match: false,
      signature_valid: false,
      kid,
      issuer_trusted: false,
      reason: "non_canonical_payload",
    };
  }

  const computedSha = crypto.createHash("sha256").update(canonicalBytes).digest("hex");
  const normClaimed = claimedSha.trim().toLowerCase();
  const shaMatch =
    SHA256_HEX_RE.test(normClaimed) &&
    crypto.timingSafeEqual(Buffer.from(computedSha, "ascii"), Buffer.from(normClaimed, "ascii"));

  if (!(keyring instanceof Map) || keyring.size === 0) {
    return {
      valid: false,
      payload_sha256_match: shaMatch,
      signature_valid: false,
      kid,
      issuer_trusted: false,
      reason: "verification_keyring_unavailable",
    };
  }

  const pubKey = keyring.get(kid);
  if (!pubKey) {
    return {
      valid: false,
      payload_sha256_match: shaMatch,
      signature_valid: false,
      kid,
      issuer_trusted: false,
      reason: "unknown_signing_key",
    };
  }

  let sigValid = false;
  let sigEncodingError = false;
  try {
    const sigBytes = decodeBase64UrlStrict(sigB64u);
    if (sigBytes.length !== 64) {
      sigEncodingError = true;
    } else {
      sigValid = crypto.verify(null, canonicalBytes, pubKey, sigBytes);
    }
  } catch {
    sigEncodingError = true;
  }

  const valid = Boolean(shaMatch && sigValid);
  const reason = valid
    ? null
    : !shaMatch
      ? "payload_sha256_mismatch"
      : sigEncodingError
        ? "invalid_signature_encoding"
        : "invalid_signature";

  return {
    valid,
    payload_sha256_match: shaMatch,
    signature_valid: sigValid,
    kid,
    issuer_trusted: valid,
    computed_payload_sha256: computedSha,
    reason,
  };
}
