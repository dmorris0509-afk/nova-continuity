#!/usr/bin/env python3
"""Offline custody signer for an unsigned evidence export manifest.

Run on the separately controlled custody workstation after transferring the
unsigned package manifest. The private key never needs to touch the DB host.
"""
import argparse
import json
import os
import hashlib
import stat
from pathlib import Path
from nacl.signing import SigningKey


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sign_manifest(package_dir, key_file):
    root = Path(package_dir).resolve(strict=True)
    manifest_path = root / "manifest.json"
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "signature_hex" in raw:
        raise ValueError("manifest is already signed; refusing to replace custody signature")
    manifest = raw.get("manifest") if isinstance(raw, dict) and "manifest" in raw else raw
    if not isinstance(manifest, dict) or manifest.get("manifest_schema_version") != 1:
        raise ValueError("unsupported or malformed unsigned manifest")
    export_path = (root / manifest.get("export_file", "")).resolve(strict=True)
    if not export_path.is_relative_to(root) or not export_path.is_file():
        raise ValueError("export file is missing or escapes package directory")
    export_bytes = export_path.read_bytes()
    if hashlib.sha256(export_bytes).hexdigest() != manifest.get("export_sha256") or len(export_bytes) != manifest.get("export_size_bytes"):
        raise ValueError("export bytes do not match unsigned manifest; refusing to sign")
    try:
        exported = json.loads(export_bytes)
        counts = {"events": len(exported["events"]), "ledger": len(exported["ledger"]), "legacy_event_baselines": len(exported["legacy_event_baselines"])}
        if counts != manifest.get("record_counts"):
            raise ValueError("export record counts do not match unsigned manifest")
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"export content is malformed: {exc}") from exc
    key_path = Path(key_file)
    if key_path.is_symlink() or not key_path.is_file():
        raise ValueError("custody signing key must be a regular, non-symlink file")
    if os.name == "posix" and stat.S_IMODE(key_path.stat().st_mode) & 0o077:
        raise ValueError("custody signing key file permissions must exclude group and other access (use chmod 600)")
    try: key_bytes = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
    except ValueError as exc: raise ValueError("custody signing key must be 32-byte Ed25519 private-key hex") from exc
    if len(key_bytes) != 32: raise ValueError("custody signing key must be exactly 32 bytes")
    key = SigningKey(key_bytes)
    public = key.verify_key.encode()
    manifest["custody_signer_public_key"] = public.hex()
    manifest["custody_signer_fingerprint_sha256"] = hashlib.sha256(public).hexdigest()
    envelope = {"manifest": manifest, "signature_hex": key.sign(canonical(manifest)).signature.hex()}
    manifest_path.write_text(json.dumps(envelope, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"manifest_path": str(manifest_path), "custody_signer_public_key": public.hex(), "custody_signer_fingerprint_sha256": manifest["custody_signer_fingerprint_sha256"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package_dir", type=Path)
    parser.add_argument("--custody-signing-key-file", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(sign_manifest(args.package_dir, args.custody_signing_key_file), sort_keys=True, indent=2))

if __name__ == "__main__": main()
