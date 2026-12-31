/**
 * Offline RFC 8785 (JCS) + NIST FIPS 204 ML-DSA-65 / ES384 / legacy Ed25519
 * verification for separated financial provenance receipts.
 *
 * Zero external npm dependencies — uses Node's built-in `node:crypto`
 * (ML-DSA-65 requires Node 24+ / OpenSSL 3.5+; ES384 & Ed25519 work on Node 20+).
 */
import crypto from "node:crypto";
import { canonicalJsonBytes } from "./jcs.mjs";

export const DEFAULT_JWKS_URI = "https://capitalrefinery.com/app/api/.well-known/jwks.json";
export const SIGNATURE_ALG = "EdDSA";
export const ES384_ALG = "ES384";
export const ML_DSA_65_ALG = "ML-DSA-65";
export const SUPPORTED_SIGNATURE_ALGS = new Set([SIGNATURE_ALG, ES384_ALG, ML_DSA_65_ALG]);

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
// ASN.1 SubjectPublicKeyInfo DER prefix for OID 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65) + 1952 raw bytes
const ML_DSA_65_SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const ML_DSA_65_PUB_BYTES = 1952;
const ML_DSA_65_SIG_BYTES = 3309;
const ES384_COORD_BYTES = 48;
const ES384_SIG_BYTES = 96;
const ED25519_SIG_BYTES = 64;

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

function keyAlgorithmForPublicKey(pubKey) {
  const type = pubKey.asymmetricKeyType;
  if (type === "ml-dsa-65") return ML_DSA_65_ALG;
  if (type === "ed25519") return SIGNATURE_ALG;
  if (type === "ec" && pubKey.asymmetricKeyDetails?.namedCurve === "secp384r1") {
    return ES384_ALG;
  }
  return null;
}

/**
 * Parse a JWKS object into a Map<kid, KeyObject> supporting:
 *   - ML-DSA-65 post-quantum AKP JWKs (kty="AKP", alg="ML-DSA-65", pub=base64url(1952B))
 *   - NIST P-384 EC JWKs (kty="EC", crv="P-384", x, y)
 *   - Legacy Ed25519 OKP JWKs (kty="OKP", crv="Ed25519", x)
 */
export function parseJwks(jwks) {
  if (!jwks || !Array.isArray(jwks.keys)) {
    throw new Error("Invalid JWKS document: missing keys array");
  }
  const keyring = new Map();
  for (const jwk of jwks.keys) {
    if (!jwk || typeof jwk.kid !== "string" || !jwk.kid.trim()) continue;
    try {
      if (jwk.kty === "AKP" && jwk.alg === ML_DSA_65_ALG && typeof jwk.pub === "string") {
        const rawPub = decodeBase64UrlStrict(jwk.pub);
        if (rawPub.length !== ML_DSA_65_PUB_BYTES) continue;
        const spkiDer = Buffer.concat([ML_DSA_65_SPKI_PREFIX, rawPub]);
        const pubKey = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
        keyring.set(jwk.kid, pubKey);
      } else if (
        jwk.kty === "EC" &&
        jwk.crv === "P-384" &&
        typeof jwk.x === "string" &&
        typeof jwk.y === "string"
      ) {
        const xBuf = decodeBase64UrlStrict(jwk.x);
        const yBuf = decodeBase64UrlStrict(jwk.y);
        if (xBuf.length !== ES384_COORD_BYTES || yBuf.length !== ES384_COORD_BYTES) continue;
        const pubKey = crypto.createPublicKey({
          key: { kty: "EC", crv: "P-384", x: jwk.x, y: jwk.y },
          format: "jwk",
        });
        keyring.set(jwk.kid, pubKey);
      } else if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") {
        const pubKey = crypto.createPublicKey({
          key: { kty: "OKP", crv: "Ed25519", x: jwk.x },
          format: "jwk",
        });
        keyring.set(jwk.kid, pubKey);
      }
    } catch {
      // Skip unsupported key types on older Node runtimes (e.g., ML-DSA-65 on Node < 24)
    }
  }
  return keyring;
}

/** Backward-compatible alias for v1 callers. */
export const parseEd25519Jwks = parseJwks;

/**
 * Fetch and parse a remote JWKS document (ML-DSA-65, P-384, and historical Ed25519).
 */
export async function fetchJwks(jwksUri = DEFAULT_JWKS_URI) {
  const res = await fetch(jwksUri, {
    headers: { accept: "application/json" },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch JWKS (${res.status} ${res.statusText}): ${jwksUri}`);
  }
  const jwks = await res.json();
  return parseJwks(jwks);
}

/** Backward-compatible alias for v1 callers. */
export const fetchEd25519Jwks = fetchJwks;

/**
 * Cryptographically verify a separated verification receipt envelope offline.
 *
 * Enforces strict algorithm-to-key binding across ML-DSA-65, ES384, and legacy EdDSA.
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
  if (!SUPPORTED_SIGNATURE_ALGS.has(alg) || !kid || typeof sigB64u !== "string") {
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
      computed_payload_sha256: computedSha,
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
      computed_payload_sha256: computedSha,
      reason: "unknown_signing_key",
    };
  }

  const expectedKeyAlg = keyAlgorithmForPublicKey(pubKey);
  if (!expectedKeyAlg || expectedKeyAlg !== alg) {
    return {
      valid: false,
      payload_sha256_match: shaMatch,
      signature_valid: false,
      kid,
      issuer_trusted: false,
      computed_payload_sha256: computedSha,
      reason: "signature_algorithm_mismatch",
    };
  }

  const expectedSigLen =
    alg === ML_DSA_65_ALG
      ? ML_DSA_65_SIG_BYTES
      : alg === ES384_ALG
        ? ES384_SIG_BYTES
        : ED25519_SIG_BYTES;

  let sigValid = false;
  let sigEncodingError = false;
  try {
    const sigBytes = decodeBase64UrlStrict(sigB64u);
    if (sigBytes.length !== expectedSigLen) {
      sigEncodingError = true;
    } else if (alg === ES384_ALG) {
      sigValid = crypto.verify(
        "sha384",
        canonicalBytes,
        { key: pubKey, dsaEncoding: "ieee-p1363" },
        sigBytes,
      );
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
    alg,
    kid,
    issuer_trusted: valid,
    computed_payload_sha256: computedSha,
    reason,
  };
}
