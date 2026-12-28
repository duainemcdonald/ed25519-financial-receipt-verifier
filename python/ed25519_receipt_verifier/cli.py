"""CLI entrypoint for offline RFC 8785 + Ed25519 receipt verification."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .verifier import DEFAULT_JWKS_URI, fetch_ed25519_jwks, parse_ed25519_jwks, verify_receipt_envelope


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify-financial-receipt-py",
        description="Verify an RFC 8785 (JCS) + Ed25519 financial provenance receipt offline against a JWKS.",
    )
    parser.add_argument("receipt", help="Path to the signed receipt envelope JSON file")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--jwks-file", help="Path to a local RFC 7517 JWKS JSON file")
    group.add_argument("--jwks-url", help=f"Remote JWKS URL (default: payload.jwks_uri or {DEFAULT_JWKS_URI})")
    args = parser.parse_args(argv)

    envelope = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
    if args.jwks_file:
        keyring = parse_ed25519_jwks(json.loads(Path(args.jwks_file).read_text(encoding="utf-8")))
    else:
        payload = envelope.get("payload") if isinstance(envelope, dict) else None
        url = args.jwks_url or (payload.get("jwks_uri") if isinstance(payload, dict) else None) or DEFAULT_JWKS_URI
        keyring = fetch_ed25519_jwks(url)

    result = verify_receipt_envelope(envelope, keyring)
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
