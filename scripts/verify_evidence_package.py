#!/usr/bin/env python3
"""Verify export package manifest signature and export bytes using an out-of-band public key."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey


def canonical(value): return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
def sha(data): return hashlib.sha256(data).hexdigest()


def verify_package(package_dir, trusted_custody_public_key_hex):
    root = Path(package_dir).resolve(strict=True)
    errors = []
    try:
        manifest_envelope = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        manifest = manifest_envelope["manifest"]
        signature = manifest_envelope["signature_hex"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return {"status": "FAIL", "errors": [f"manifest unreadable or malformed: {exc}"]}
    if manifest.get("manifest_schema_version") != 1 or manifest.get("export_schema_version") != 1: errors.append("unsupported manifest or export schema version")
    if manifest.get("export_file") != "ledger-export.json": errors.append("unexpected export filename")
    try:
        export_path = (root / manifest["export_file"]).resolve(strict=True)
        if not export_path.is_relative_to(root) or not export_path.is_file(): raise ValueError("export path escapes package or is not a regular file")
        data = export_path.read_bytes()
    except (OSError, ValueError, KeyError) as exc:
        data = b""; errors.append(f"export file unavailable or unsafe: {exc}")
    actual_hash = sha(data)
    if actual_hash != manifest.get("export_sha256"): errors.append("export SHA-256 does not match manifest")
    if len(data) != manifest.get("export_size_bytes"): errors.append("export byte length does not match manifest")
    signature_verified = False
    if not isinstance(trusted_custody_public_key_hex, str) or len(trusted_custody_public_key_hex) != 64:
        errors.append("out-of-band custody public key is malformed")
    else:
        try:
            trusted = bytes.fromhex(trusted_custody_public_key_hex)
            claimed = bytes.fromhex(manifest.get("custody_signer_public_key", ""))
            if claimed != trusted: errors.append("manifest custody key does not match out-of-band trust anchor")
            VerifyKey(trusted).verify(canonical(manifest), bytes.fromhex(signature))
            signature_verified = claimed == trusted
        except (BadSignatureError, ValueError, TypeError): errors.append("manifest signature invalid")
    try:
        claimed_key = bytes.fromhex(manifest.get("custody_signer_public_key", ""))
        if len(claimed_key) != 32 or manifest.get("custody_signer_fingerprint_sha256") != sha(claimed_key):
            errors.append("custody public-key fingerprint mismatch")
    except (ValueError, TypeError):
        errors.append("custody public-key fingerprint input malformed")
    try:
        export = json.loads(data)
        counts = {"events": len(export["events"]), "ledger": len(export["ledger"]), "legacy_event_baselines": len(export["legacy_event_baselines"])}
        if counts != manifest.get("record_counts"): errors.append("export record counts do not match manifest")
    except (ValueError, KeyError, TypeError): errors.append("export JSON or required record arrays malformed")
    return {"schema_version": 1, "status": "FAIL" if errors else "PASS", "package_dir": str(root), "export_sha256": actual_hash, "record_counts": counts if "counts" in locals() else None, "custody_signature_verified": signature_verified, "errors": errors, "interpretation": "Verifies manifest authenticity and package-byte integrity against the supplied out-of-band public key; does not prove database completeness, source identity, or snapshot correctness."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package_dir", type=Path)
    parser.add_argument("--trusted-custody-public-key", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    result = verify_package(args.package_dir, args.trusted_custody_public_key)
    rendered = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.output: args.output.write_text(rendered)
    else: sys.stdout.write(rendered)
    return 0 if result["status"] == "PASS" else 1

if __name__ == "__main__": raise SystemExit(main())
