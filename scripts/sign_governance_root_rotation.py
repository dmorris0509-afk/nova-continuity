#!/usr/bin/env python3
"""Offline-sign a governance root successor authorization with the CURRENT root key."""
import argparse
import json
from pathlib import Path
from nacl.signing import SigningKey
from backend.ledger.crypto import canonical_json_bytes

REQUIRED = {"rotation_id", "prior_public_key", "new_public_key", "reason", "change_reference", "issued_at", "expires_at"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorization", required=True)
    parser.add_argument("--current-root-private-key", required=True)
    args = parser.parse_args()
    path = Path(args.current_root_private_key)
    if path.stat().st_mode & 0o077:
        parser.error("root private key file must be owner-only (chmod 600)")
    try:
        key_hex = path.read_text(encoding="utf-8").strip()
        if len(key_hex) != 64:
            raise ValueError("private key must contain 64 hexadecimal characters")
        key = SigningKey(bytes.fromhex(key_hex))
        body = json.loads(Path(args.authorization).read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(f"invalid key or authorization input: {exc}")
    if set(body) != REQUIRED:
        parser.error(f"authorization fields must be exactly: {', '.join(sorted(REQUIRED))}")
    if body["prior_public_key"].lower() != key.verify_key.encode().hex():
        parser.error("prior_public_key does not match the supplied current root private key")
    body["signature"] = key.sign(canonical_json_bytes(body)).signature.hex()
    print(json.dumps(body, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
