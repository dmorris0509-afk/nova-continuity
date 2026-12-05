#!/usr/bin/env python3
"""Offline signer for Nova Continuity root-authorized signer lifecycle requests.

Keep the governance private key offline. This utility emits a signed request;
it does not deploy configuration or submit the request to the API.
"""
import argparse
import json
import os
from pathlib import Path

from nacl.signing import SigningKey

from backend.ledger.crypto import canonical_json_bytes

REQUIRED = {
    "authorization_id", "signer_id", "public_key", "prior_status", "new_status",
    "reason", "change_reference", "issued_at", "expires_at",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorization", required=True, help="JSON file containing unsigned authorization fields")
    parser.add_argument("--private-key", required=True, help="offline Ed25519 private key file containing 64 hex characters")
    args = parser.parse_args()
    key_path = Path(args.private_key)
    mode = key_path.stat().st_mode & 0o777
    if mode & 0o077:
        parser.error("governance private key file must not be accessible by group or other users (chmod 600)")
    key_hex = key_path.read_text(encoding="utf-8").strip()
    if len(key_hex) != 64:
        parser.error("governance private key file must contain exactly 64 hexadecimal characters")
    try:
        key = SigningKey(bytes.fromhex(key_hex))
        authorization = json.loads(Path(args.authorization).read_text(encoding="utf-8"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        parser.error(f"invalid key or authorization input: {exc}")
    if set(authorization) != REQUIRED:
        parser.error(f"authorization fields must be exactly: {', '.join(sorted(REQUIRED))}")
    authorization["signature"] = key.sign(canonical_json_bytes(authorization)).signature.hex()
    print(json.dumps(authorization, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
