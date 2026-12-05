#!/usr/bin/env python3
"""Independent, read-only verifier for an exported Nova Continuity event ledger.

Export schema:
{
  "events": [{"seq":1,"id":"...","timestamp":123,"name":"...",
              "parentId":null,"payload":{},"metadata":{},"created_at":"ISO-8601"}],
  "ledger": [{"seq":1,"event_seq":1,"prev_hash":null,"payload_hash":"...",
              "chain_hash":"...","signature_hex":"...","signer_id":"...",
              "binding_version":3,"created_at":"ISO-8601"}],
  "legacy_event_baselines": [{"event_seq":1,"event_id":"...","classification":"..."}]
}
Trust file (separate/out-of-band): trusted_signer_public_keys, signer_policies,
governance_recovery_public_keys, governance_recovery_threshold.
"""
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
ATTESTATION_FIELDS = ("attestation_id", "attestation_type", "subject", "evidence_reference", "evidence_sha256", "assertion", "verification_method", "observed_at", "issued_at", "expires_at", "deployment_commit", "configuration_sha256")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def timestamp_text(value):
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValueError("created_at must be an ISO-8601 timestamp")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def event_binding(event):
    return sha(canonical({"id": str(event["id"]), "timestamp": int(event["timestamp"]), "name": str(event["name"]), "parentId": event.get("parentId"), "payload": event.get("payload"), "metadata": event.get("metadata") or {}}))


def verify_signature(public_hex, message, signature_hex):
    if not isinstance(public_hex, str) or not HEX64.fullmatch(public_hex) or not isinstance(signature_hex, str):
        return False
    try:
        VerifyKey(bytes.fromhex(public_hex)).verify(message, bytes.fromhex(signature_hex))
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False


def verify_export(export, trust):
    errors, warnings, verified = [], [], 0
    events = export.get("events") if isinstance(export, dict) else None
    ledger = export.get("ledger") if isinstance(export, dict) else None
    baselines = export.get("legacy_event_baselines", []) if isinstance(export, dict) else []
    if not isinstance(events, list) or not isinstance(ledger, list) or not isinstance(baselines, list):
        return {"schema_version": 1, "status": "FAIL", "errors": ["events, ledger, and legacy_event_baselines must be arrays"]}
    event_by_seq = {}
    for event in events:
        try:
            seq = int(event["seq"])
            if seq in event_by_seq: errors.append(f"duplicate event sequence {seq}")
            event_by_seq[seq] = event
        except (TypeError, KeyError, ValueError): errors.append("event missing valid sequence")
    baseline_by_seq = {}
    for item in baselines:
        try:
            seq = int(item["event_seq"])
            if seq in baseline_by_seq: errors.append(f"duplicate legacy baseline for event {seq}")
            baseline_by_seq[seq] = item
            event = event_by_seq.get(seq)
            if event is None or event.get("id") != item.get("event_id"):
                errors.append(f"legacy baseline event identity mismatch at sequence {seq}")
        except (TypeError, KeyError, ValueError): errors.append("malformed legacy baseline")
    ledger_by_event = {}
    ordered_ledger = sorted(ledger, key=lambda x: x.get("seq", -1) if isinstance(x, dict) else -1)
    previous = None
    invalid_ledger_event_seqs = set()
    chain_compromised = False
    trusted = trust.get("trusted_signer_public_keys", {}) if isinstance(trust, dict) else {}
    policies = trust.get("signer_policies", {}) if isinstance(trust, dict) else {}
    if not isinstance(trusted, dict) or not isinstance(policies, dict):
        errors.append("trust file signer keys and policies must be objects"); trusted = {}; policies = {}
    for expected, record in enumerate(ordered_ledger, 1):
        errors_before_record = len(errors)
        event_seq_for_record = None
        if chain_compromised:
            errors.append(f"ledger record {expected} descends from an invalid prior record")
        try:
            seq, event_seq = int(record["seq"]), int(record["event_seq"])
            event_seq_for_record = event_seq
            if seq != expected: errors.append(f"ledger sequence gap: expected {expected}, found {seq}")
            if event_seq in ledger_by_event: errors.append(f"duplicate ledger record for event sequence {event_seq}")
            ledger_by_event[event_seq] = record
            event = event_by_seq.get(event_seq)
            if event is None: errors.append(f"ledger record {seq} references missing event {event_seq}"); continue
            if record.get("prev_hash") != previous: errors.append(f"ledger previous hash mismatch at record {seq}")
            version = int(record["binding_version"])
            if version == 1: payload_hash = sha(canonical(event.get("payload")))
            elif version in (2, 3): payload_hash = event_binding(event)
            else: errors.append(f"unsupported binding version {version} at record {seq}"); continue
            if payload_hash != record.get("payload_hash"): errors.append(f"event binding hash mismatch at record {seq}")
            if version == 3:
                body = {"prev_hash": previous, "event_binding": payload_hash, "event_seq": event_seq, "created_at": timestamp_text(record["created_at"]), "signer_id": record["signer_id"], "binding_version": version}
            else:
                body = {"prev_hash": previous, "payload_hash": payload_hash, "event_seq": event_seq, "created_at": timestamp_text(record["created_at"])}
                warnings.append(f"legacy binding version {version} at ledger record {seq} has incomplete event/signer coverage")
            chain = sha(canonical(body))
            if chain != record.get("chain_hash"): errors.append(f"ledger chain hash mismatch at record {seq}")
            pub = trusted.get(record.get("signer_id"))
            if not verify_signature(pub, bytes.fromhex(chain), record.get("signature_hex")):
                errors.append(f"ledger signature invalid or signer untrusted at record {seq}")
            status = policies.get(record.get("signer_id"), "active")
            if status not in ("active", "retired", "revoked"): errors.append(f"unsupported signer lifecycle status at record {seq}")
            if status == "revoked": errors.append(f"signer revoked at ledger record {seq}; trust adjudication required")
            previous = record.get("chain_hash")
            verified += 1
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            errors.append(f"malformed ledger record: {exc}")
        if len(errors) > errors_before_record:
            chain_compromised = True
            if event_seq_for_record is not None:
                invalid_ledger_event_seqs.add(event_seq_for_record)
    for seq, event in event_by_seq.items():
        if seq not in ledger_by_event and seq not in baseline_by_seq:
            errors.append(f"event {seq} is neither ledgered nor classified as legacy")
        elif seq in baseline_by_seq:
            warnings.append(f"event {seq} is classified legacy unsigned: {baseline_by_seq[seq].get('classification')}")
    for event_seq in ledger_by_event:
        if event_seq not in event_by_seq: errors.append(f"orphan ledger record references event {event_seq}")
    attestation_results = []
    recovery_keys = trust.get("governance_recovery_public_keys", {}) if isinstance(trust, dict) else {}
    threshold = trust.get("governance_recovery_threshold") if isinstance(trust, dict) else None
    valid_recovery_config = isinstance(recovery_keys, dict) and isinstance(threshold, int) and not isinstance(threshold, bool) and 2 <= threshold <= len(recovery_keys)
    key_values = [v.lower() for v in recovery_keys.values() if isinstance(v, str)] if isinstance(recovery_keys, dict) else []
    if not valid_recovery_config or len(key_values) != len(recovery_keys) or len(set(key_values)) != len(key_values):
        valid_recovery_config = False
    seen_attestations = set()
    for event in events:
        if event.get("name") != "Governance.EvidenceAttested": continue
        payload = event.get("payload") or {}
        aid = payload.get("attestation_id")
        item = {"event_seq": event.get("seq"), "attestation_id": aid, "errors": [], "valid_custodians": []}
        if not isinstance(aid, str) or not aid: item["errors"].append("missing attestation ID")
        elif aid in seen_attestations: item["errors"].append("duplicate attestation ID")
        else: seen_attestations.add(aid)
        if not valid_recovery_config: item["errors"].append("invalid or aliased external recovery trust configuration")
        fields = {key: payload[key] for key in ATTESTATION_FIELDS if key in payload}
        missing = [key for key in ATTESTATION_FIELDS if key not in payload]
        if missing: item["errors"].append("attestation signed fields missing: " + ", ".join(missing))
        signatures = payload.get("recovery_signatures")
        if valid_recovery_config and isinstance(signatures, dict):
            for custodian, sig in signatures.items():
                if verify_signature(recovery_keys.get(custodian), canonical(fields), sig): item["valid_custodians"].append(custodian)
                else: item["errors"].append(f"invalid or untrusted custodian signature: {custodian}")
            if len(item["valid_custodians"]) < threshold: item["errors"].append(f"recovery quorum not met: {len(item['valid_custodians'])}/{threshold}")
        else: item["errors"].append("recovery signatures missing or malformed")
        event_record = ledger_by_event.get(int(event["seq"])) if str(event.get("seq", "")).isdigit() else None
        if event_record is None: item["errors"].append("attestation event has no ledger record")
        elif event_record.get("binding_version") != 3: item["errors"].append("attestation event is not fully bound by ledger v3")
        elif int(event.get("seq")) in invalid_ledger_event_seqs: item["errors"].append("attestation event ledger record failed independent chain or signature verification")
        if payload.get("attestation_semantics") != "custodian-quorum-attested; evidence-content-not-independently-fetched-or-verified":
            item["errors"].append("attestation semantics marker missing or unexpected")
        item["status"] = "FAIL" if item["errors"] else "PASS"
        attestation_results.append(item)
    status = "FAIL" if errors or any(x["status"] == "FAIL" for x in attestation_results) else ("INCOMPLETE" if warnings else "PASS")
    return {"schema_version": 1, "status": status, "events": len(events), "ledger_records": len(ledger), "cryptographically_processed_records": verified, "attestations": attestation_results, "errors": errors, "warnings": warnings, "interpretation": "Independent replay of supplied export only. Requires complete, authentic export and separately governed trust anchors; does not prove source database completeness, physical custodian identity, key custody, or assertion truth."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("--trust", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try: result = verify_export(json.loads(args.export.read_text()), json.loads(args.trust.read_text()))
    except (OSError, json.JSONDecodeError) as exc: parser.error(str(exc))
    rendered = json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    if args.output: args.output.write_text(rendered)
    else: sys.stdout.write(rendered)
    return 0 if result["status"] == "PASS" else 2 if result["status"] == "INCOMPLETE" else 1

if __name__ == "__main__": raise SystemExit(main())
