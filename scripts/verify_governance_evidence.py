#!/usr/bin/env python3
"""Offline verifier for Closure 010 governance evidence attestations.

Input bundle: {"attestations": [{"payload": {...}}]} or a single {"payload": {...}}.
Trust file (separate, independently distributed):
{"recovery_public_keys": {"custodian-id": "<64 hex>"}, "recovery_threshold": 2}
Evidence references are resolved only beneath --evidence-root. Missing evidence is
UNVERIFIABLE, never PASS. Deployment comparisons require independently supplied
--expected-commit and --expected-config-sha256 values.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

SIGNED_FIELDS = (
    "attestation_id", "attestation_type", "subject", "evidence_reference",
    "evidence_sha256", "assertion", "verification_method", "observed_at",
    "issued_at", "expires_at", "deployment_commit", "configuration_sha256",
)
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_bundle(bundle, trust, evidence_root=None, expected_commit=None, expected_config=None):
    findings = []
    keys = trust.get("recovery_public_keys", {})
    threshold = trust.get("recovery_threshold")
    trust_valid = isinstance(keys, dict) and isinstance(threshold, int) and not isinstance(threshold, bool) and 2 <= threshold <= len(keys)
    key_values = [v.lower() for v in keys.values() if isinstance(v, str)] if isinstance(keys, dict) else []
    if not trust_valid or len(key_values) != len(keys) or len(set(key_values)) != len(key_values):
        trust_valid = False
    records = bundle.get("attestations") if isinstance(bundle, dict) else None
    if records is None and isinstance(bundle, dict) and "payload" in bundle:
        records = [bundle]
    if not isinstance(records, list) or not records:
        return {"schema_version": 1, "status": "FAIL", "attestations": [], "errors": ["bundle must contain at least one attestation"]}
    seen_ids = set()
    for index, record in enumerate(records):
        payload = record.get("payload", record) if isinstance(record, dict) else None
        item = {"index": index, "attestation_id": None, "checks": {}, "errors": [], "unverifiable": []}
        if not isinstance(payload, dict):
            item["errors"].append("attestation payload must be an object")
            findings.append(item); continue
        aid = payload.get("attestation_id")
        item["attestation_id"] = aid
        if not isinstance(aid, str) or not aid:
            item["errors"].append("missing attestation_id")
        elif aid in seen_ids:
            item["errors"].append("duplicate attestation_id in bundle")
        else:
            seen_ids.add(aid)
        if not trust_valid:
            item["errors"].append("external trust file has invalid threshold, malformed keys, or duplicate public-key aliases")
        signatures = payload.get("recovery_signatures")
        signed_fields = {k: payload[k] for k in SIGNED_FIELDS if k in payload}
        missing_fields = [k for k in SIGNED_FIELDS if k not in payload and k not in ("deployment_commit", "configuration_sha256")]
        if missing_fields:
            item["errors"].append("missing signed fields: " + ", ".join(missing_fields))
        valid_signers = []
        invalid_signers = []
        if trust_valid and isinstance(signatures, dict):
            for signer_id, sig in signatures.items():
                pub = keys.get(signer_id)
                try:
                    if not isinstance(pub, str) or not HEX64.fullmatch(pub) or not isinstance(sig, str):
                        raise ValueError("malformed key or signature")
                    VerifyKey(bytes.fromhex(pub)).verify(canonical(signed_fields), bytes.fromhex(sig))
                    valid_signers.append(signer_id)
                except (BadSignatureError, ValueError, TypeError):
                    invalid_signers.append(signer_id)
        else:
            invalid_signers = list(signatures) if isinstance(signatures, dict) else ["<missing-or-malformed>"]
        item["checks"]["custodian_signatures"] = {"valid_signers": sorted(valid_signers), "invalid_signers": sorted(invalid_signers), "threshold": threshold if trust_valid else None}
        if invalid_signers:
            item["errors"].append("one or more submitted custodian signatures are invalid or untrusted")
        if trust_valid and len(valid_signers) < threshold:
            item["errors"].append(f"custodian quorum not met ({len(valid_signers)}/{threshold})")
        ref = payload.get("evidence_reference")
        expected_hash = payload.get("evidence_sha256")
        if not isinstance(expected_hash, str) or not HEX64.fullmatch(expected_hash):
            item["errors"].append("evidence_sha256 is malformed")
        elif evidence_root is None:
            item["unverifiable"].append("evidence bytes not supplied; digest claim not independently recomputed")
        else:
            try:
                root = Path(evidence_root).resolve(strict=True)
                target = (root / str(ref)).resolve(strict=True)
                if not target.is_relative_to(root) or not target.is_file():
                    raise ValueError("evidence reference escapes root or is not a regular file")
                actual = digest(target.read_bytes())
                item["checks"]["evidence_sha256"] = {"expected": expected_hash.lower(), "actual": actual, "match": actual == expected_hash.lower()}
                if actual != expected_hash.lower():
                    item["errors"].append("evidence content hash mismatch")
            except (OSError, ValueError, TypeError) as exc:
                item["unverifiable"].append(f"evidence unavailable or unsafe to resolve: {exc}")
        if payload.get("attestation_type") == "deployment-verification":
            if expected_commit is None:
                item["unverifiable"].append("deployment commit has no independent expected value")
            else:
                actual_commit = payload.get("deployment_commit")
                match = isinstance(actual_commit, str) and actual_commit.lower() == expected_commit.lower()
                item["checks"]["deployment_commit"] = {"attested": actual_commit, "expected": expected_commit, "match": match}
                if not match: item["errors"].append("deployment commit mismatch")
            if expected_config is None:
                item["unverifiable"].append("configuration fingerprint has no independent expected value")
            else:
                actual_config = payload.get("configuration_sha256")
                match = isinstance(actual_config, str) and actual_config.lower() == expected_config.lower()
                item["checks"]["configuration_sha256"] = {"attested": actual_config, "expected": expected_config, "match": match}
                if not match: item["errors"].append("configuration fingerprint mismatch")
        item["status"] = "FAIL" if item["errors"] else ("UNVERIFIABLE" if item["unverifiable"] else "PASS")
        findings.append(item)
    statuses = [x["status"] for x in findings]
    overall = "FAIL" if "FAIL" in statuses else ("UNVERIFIABLE" if "UNVERIFIABLE" in statuses else "PASS")
    return {"schema_version": 1, "status": overall, "attestations": findings,
            "interpretation": "Verifies supplied bytes, signatures, and externally supplied comparisons only; does not prove custodian identity, key custody, assertion truth, or live deployment state."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--trust", required=True, type=Path, help="separately governed trust-anchor JSON")
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--expected-commit")
    parser.add_argument("--expected-config-sha256")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        result = verify_bundle(json.loads(args.bundle.read_text()), json.loads(args.trust.read_text()), args.evidence_root, args.expected_commit, args.expected_config_sha256)
    except (OSError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    rendered = json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    if args.output: args.output.write_text(rendered)
    else: sys.stdout.write(rendered)
    return 0 if result["status"] == "PASS" else 2 if result["status"] == "UNVERIFIABLE" else 1

if __name__ == "__main__":
    raise SystemExit(main())
