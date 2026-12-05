#!/usr/bin/env python3
"""Offline-sign one governance rotation/recovery authorization as a named custodian."""
import argparse
import json
from pathlib import Path
from nacl.signing import SigningKey
from backend.ledger.crypto import canonical_json_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorization", required=True, help="JSON containing only the fields to be jointly authorized")
    parser.add_argument("--custodian-id", required=True)
    parser.add_argument("--custodian-private-key", required=True)
    parser.add_argument("--expected-public-key", required=True, help="Public key registered for this custodian")
    args = parser.parse_args()
    path = Path(args.custodian_private_key)
    if path.stat().st_mode & 0o077:
        parser.error("custodian private key file must be owner-only (chmod 600)")
    try:
        key_hex = path.read_text(encoding="utf-8").strip()
        if len(key_hex) != 64:
            raise ValueError("private key must contain 64 hexadecimal characters")
        key = SigningKey(bytes.fromhex(key_hex))
        body = json.loads(Path(args.authorization).read_text(encoding="utf-8"))
        expected = bytes.fromhex(args.expected_public_key)
        if key.verify_key.encode() != expected:
            raise ValueError("private key does not match the configured custodian public key")
        if not isinstance(body, dict) or not body or "signature" in body or "recovery_signatures" in body:
            raise ValueError("authorization must be a non-empty object without signature fields")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(f"invalid key or authorization input: {exc}")
    signature = key.sign(canonical_json_bytes(body)).signature.hex()
    print(json.dumps({"custodian_id": args.custodian_id, "signature": signature}, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
