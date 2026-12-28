#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { DEFAULT_JWKS_URI, fetchEd25519Jwks, parseEd25519Jwks, verifyReceiptEnvelope } from "../js/verifier.mjs";

function usage() {
  console.error(`Usage:
  verify-financial-receipt <receipt.json> [--jwks-file <jwks.json> | --jwks-url <url>]

Defaults:
  --jwks-url ${DEFAULT_JWKS_URI}`);
}

const args = process.argv.slice(2);
if (!args.length || args.includes("-h") || args.includes("--help")) {
  usage();
  process.exit(args.length ? 0 : 2);
}

const receiptPath = args[0];
const jwksFileIdx = args.indexOf("--jwks-file");
const jwksUrlIdx = args.indexOf("--jwks-url");

const envelope = JSON.parse(readFileSync(receiptPath, "utf8"));
let keyring;
if (jwksFileIdx >= 0 && args[jwksFileIdx + 1]) {
  keyring = parseEd25519Jwks(JSON.parse(readFileSync(args[jwksFileIdx + 1], "utf8")));
} else {
  const url =
    (jwksUrlIdx >= 0 && args[jwksUrlIdx + 1]) ||
    envelope?.payload?.jwks_uri ||
    DEFAULT_JWKS_URI;
  keyring = await fetchEd25519Jwks(url);
}

const result = verifyReceiptEnvelope(envelope, keyring);
console.log(JSON.stringify(result, null, 2));
process.exit(result.valid ? 0 : 1);
