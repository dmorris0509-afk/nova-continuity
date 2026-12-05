#!/usr/bin/env python3
"""Create a transaction-consistent, signed, read-only ledger evidence package.

The custody signing key is an independent offline Ed25519 key, not the API or
operational ledger key. Package layout: ledger-export.json, manifest.json.
"""
import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import create_engine, select
from nacl.signing import SigningKey

from backend.models import Event, LedgerRecord, LegacyEventBaseline

EXPORT_SCHEMA_VERSION = 1
TOOL_VERSION = "0.1.0"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha(data): return hashlib.sha256(data).hexdigest()


def iso(value):
    if value is None: return None
    if value.tzinfo is None: value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _key_from_file(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("custody signing key must be a regular, non-symlink file")
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise ValueError("custody signing key file permissions must exclude group and other access (use chmod 600)")
    raw = path.read_text(encoding="utf-8").strip()
    try: key_bytes = bytes.fromhex(raw)
    except ValueError as exc: raise ValueError("custody signing key must be 32-byte Ed25519 private-key hex") from exc
    if len(key_bytes) != 32: raise ValueError("custody signing key must be exactly 32 bytes")
    return SigningKey(key_bytes)


def build_package(engine, output_dir, signing_key_path, source_id):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()): raise ValueError("output directory must be empty; refusing to overwrite prior evidence")
    signing_key = _key_from_file(signing_key_path)
    dialect = engine.dialect.name
    isolation = "REPEATABLE READ; READ ONLY" if dialect == "postgresql" else ("single SQLite read transaction" if dialect == "sqlite" else "transactional snapshot; isolation not asserted")
    connection = engine.connect()
    if dialect == "postgresql": connection = connection.execution_options(isolation_level="REPEATABLE READ")
    transaction = connection.begin()
    try:
        if dialect == "postgresql": connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        started = datetime.now(timezone.utc)
        snapshot_token = None
        if dialect == "postgresql":
            snapshot_token = connection.exec_driver_sql("SELECT txid_current_snapshot()::text").scalar_one()
        events = connection.execute(select(Event.__table__).order_by(Event.seq.asc())).mappings().all()
        ledger = connection.execute(select(LedgerRecord.__table__).order_by(LedgerRecord.seq.asc())).mappings().all()
        baselines = connection.execute(select(LegacyEventBaseline.__table__).order_by(LegacyEventBaseline.event_seq.asc())).mappings().all()
        export = {
            "schema_version": EXPORT_SCHEMA_VERSION,
            "events": [{"seq": x.seq, "id": x.id, "timestamp": x.timestamp, "name": x.name, "parentId": x.parentId, "payload": x.payload, "metadata": x["metadata"] or {}, "created_at": iso(x.created_at)} for x in events],
            "ledger": [{"seq": x.seq, "event_seq": x.event_seq, "prev_hash": x.prev_hash, "payload_hash": x.payload_hash, "chain_hash": x.chain_hash, "signature_hex": bytes(x["signature"]).hex(), "signer_id": x.signer_id, "binding_version": x.binding_version, "created_at": iso(x.created_at)} for x in ledger],
            "legacy_event_baselines": [{"event_seq": x.event_seq, "event_id": x.event_id, "classification": x.classification, "classified_at": iso(x.classified_at)} for x in baselines],
        }
        # Force canonical serialization while the read transaction is still open.
        export_bytes = json.dumps(export, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False).encode("utf-8") + b"\n"
        counts = {"events": len(events), "ledger": len(ledger), "legacy_event_baselines": len(baselines)}
        transaction.commit()
        completed = datetime.now(timezone.utc)
    except Exception:
        transaction.rollback()
        raise
    finally:
        connection.close()
    export_path = output_dir / "ledger-export.json"
    export_path.write_bytes(export_bytes)
    manifest = {
        "manifest_schema_version": 1,
        "export_schema_version": EXPORT_SCHEMA_VERSION,
        "export_file": "ledger-export.json",
        "export_sha256": sha(export_bytes),
        "export_size_bytes": len(export_bytes),
        "record_counts": counts,
        "source_id": source_id,
        "source_dialect": dialect,
        "snapshot_strategy": isolation,
        "snapshot_token": snapshot_token,
        "snapshot_started_at": iso(started),
        "snapshot_completed_at": iso(completed),
        "export_tool": "Nova Continuity Independent Evidence Exporter",
        "export_tool_version": TOOL_VERSION,
        "custody_signer_public_key": signing_key.verify_key.encode().hex(),
        "custody_signer_fingerprint_sha256": sha(signing_key.verify_key.encode()),
    }
    signature = signing_key.sign(canonical(manifest)).signature.hex()
    envelope = {"manifest": manifest, "signature_hex": signature}
    (output_dir / "manifest.json").write_text(json.dumps(envelope, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return {"package_dir": str(output_dir.resolve()), "manifest": manifest, "signature_hex": signature}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL"), help="SQLAlchemy URL; defaults to DATABASE_URL")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--source-id", required=True, help="stable non-secret identifier for the source database, e.g. nova-prod-primary")
    parser.add_argument("--custody-signing-key-file", required=True, type=Path, help="independent offline Ed25519 32-byte private key in hex; chmod 600")
    args = parser.parse_args(argv)
    if not args.database_url: parser.error("--database-url or DATABASE_URL is required")
    engine = create_engine(args.database_url, future=True, pool_pre_ping=True)
    try:
        result = build_package(engine, args.output_dir, args.custody_signing_key_file, args.source_id)
    except Exception as exc:
        parser.error(f"evidence export failed: {exc}")
    finally: engine.dispose()
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0

if __name__ == "__main__": raise SystemExit(main())
