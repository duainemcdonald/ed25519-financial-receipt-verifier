import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canonicalJsonBytes, jcsSerialize } from "../js/jcs.mjs";
import { parseEd25519Jwks, verifyReceiptEnvelope } from "../js/verifier.mjs";

const sampleJwks = JSON.parse(readFileSync(new URL("../fixtures/sample-jwks.json", import.meta.url), "utf8"));
const sampleReceipt = JSON.parse(readFileSync(new URL("../fixtures/sample-receipt.json", import.meta.url), "utf8"));

test("verifies synthetic signed receipt fixture offline", () => {
  const keyring = parseEd25519Jwks(sampleJwks);
  const res = verifyReceiptEnvelope(sampleReceipt, keyring);
  assert.equal(res.valid, true);
  assert.equal(res.payload_sha256_match, true);
  assert.equal(res.signature_valid, true);
  assert.equal(res.issuer_trusted, true);
  assert.equal(res.reason, null);
  assert.equal(res.kid, "synthetic-demo-ed25519-2026-12");
});

test("detects tampered payload", () => {
  const keyring = parseEd25519Jwks(sampleJwks);
  const tampered = structuredClone(sampleReceipt);
  tampered.payload.metrics[0].value = "999999999";
  const res = verifyReceiptEnvelope(tampered, keyring);
  assert.equal(res.valid, false);
  assert.equal(res.payload_sha256_match, false);
  assert.equal(res.reason, "payload_sha256_mismatch");
});

test("detects tampered signature even when payload_sha256 matches", () => {
  const keyring = parseEd25519Jwks(sampleJwks);
  const tampered = structuredClone(sampleReceipt);
  const flipped = Buffer.from(tampered.signature.sig_b64u.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  flipped[0] ^= 0xff;
  tampered.signature.sig_b64u = flipped.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const res = verifyReceiptEnvelope(tampered, keyring);
  assert.equal(res.valid, false);
  assert.equal(res.payload_sha256_match, true);
  assert.equal(res.signature_valid, false);
  assert.equal(res.reason, "invalid_signature");
});

test("rejects unknown signing key id", () => {
  const keyring = parseEd25519Jwks(sampleJwks);
  const copy = structuredClone(sampleReceipt);
  copy.signature.kid = "nonexistent-key";
  const res = verifyReceiptEnvelope(copy, keyring);
  assert.equal(res.valid, false);
  assert.equal(res.reason, "unknown_signing_key");
});

test("RFC 8785 JCS sorts keys by UTF-16 code units and normalizes numbers", () => {
  const obj = { "\u{1f600}": 1, "\ue000": 2, b: -0, a: 1.0 };
  const s = jcsSerialize(obj);
  // U+D83D (surrogate high of U+1F600) < U+E000 in UTF-16 code unit order
  assert.equal(s, '{"a":1,"b":0,"\u{1f600}":1,"\ue000":2}');
});

test("round-trips freshly generated Ed25519 keypair", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  const keyring = parseEd25519Jwks({ keys: [{ ...jwk, kid: "ephemeral-1", alg: "EdDSA", use: "sig" }] });
  const payload = { z: [3, 2, 1], a: "verified", refused: null };
  const canonical = canonicalJsonBytes(payload);
  const sha = crypto.createHash("sha256").update(canonical).digest("hex");
  const sig = crypto.sign(null, canonical, privateKey).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const res = verifyReceiptEnvelope(
    { payload, payload_sha256: sha, signature: { alg: "EdDSA", kid: "ephemeral-1", sig_b64u: sig } },
    keyring,
  );
  assert.equal(res.valid, true);
});

test("verifies NIST FIPS 204 ML-DSA-65 AKP JWK receipt offline and rejects alg confusion", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPub = spki.subarray(spki.length - 1952);
  const pubB64u = rawPub.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const keyring = parseEd25519Jwks({
    keys: [{ kty: "AKP", alg: "ML-DSA-65", kid: "ephemeral-mldsa65-1", pub: pubB64u, use: "sig" }],
  });
  const payload = { version: "cr.verification_receipt.v1", revenue: "42000000", dscr: null };
  const canonical = canonicalJsonBytes(payload);
  const sha = crypto.createHash("sha256").update(canonical).digest("hex");
  const sig = crypto.sign(null, canonical, privateKey).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const env = { payload, payload_sha256: sha, signature: { alg: "ML-DSA-65", kid: "ephemeral-mldsa65-1", sig_b64u: sig } };
  const res = verifyReceiptEnvelope(env, keyring);
  assert.equal(res.valid, true);
  assert.equal(res.alg, "ML-DSA-65");

  const confused = structuredClone(env);
  confused.signature.alg = "EdDSA";
  const bad = verifyReceiptEnvelope(confused, keyring);
  assert.equal(bad.valid, false);
  assert.equal(bad.reason, "signature_algorithm_mismatch");
});

test("verifies NIST P-384 ES384 EC JWK receipt offline", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  const jwk = publicKey.export({ format: "jwk" });
  const keyring = parseEd25519Jwks({
    keys: [{ kty: "EC", crv: "P-384", x: jwk.x, y: jwk.y, kid: "ephemeral-p384-1", alg: "ES384", use: "sig" }],
  });
  const payload = { version: "cr.verification_receipt.v1", ebitda: "8500000" };
  const canonical = canonicalJsonBytes(payload);
  const sha = crypto.createHash("sha256").update(canonical).digest("hex");
  const sig = crypto
    .sign("sha384", canonical, { key: privateKey, dsaEncoding: "ieee-p1363" })
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  const res = verifyReceiptEnvelope(
    { payload, payload_sha256: sha, signature: { alg: "ES384", kid: "ephemeral-p384-1", sig_b64u: sig } },
    keyring,
  );
  assert.equal(res.valid, true);
  assert.equal(res.alg, "ES384");
});
