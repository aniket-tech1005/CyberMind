import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.models.schemas import ChainVerificationResult

GENESIS_HASH = "0" * 64


def _compute_entry_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def log_audit_event(
    db: AsyncIOMotorDatabase,
    actor_id: str,
    actor_role: str,
    action: str,
    resource: str,
    decision: str,
    reason: str,
    agent: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Append a tamper-evident hash-chained entry to audit_logs."""
    last_entry = await db["audit_logs"].find_one(sort=[("seq", -1)])
    if last_entry:
        seq = int(last_entry["seq"]) + 1
        prev_hash = str(last_entry["entry_hash"])
    else:
        seq = 1
        prev_hash = GENESIS_HASH

    timestamp_iso = datetime.now(timezone.utc).isoformat()
    meta = metadata or {}

    hash_payload = {
        "seq": seq,
        "timestamp": timestamp_iso,
        "actor_id": actor_id,
        "actor_role": actor_role,
        "agent": agent,
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": reason,
        "metadata": meta,
        "prev_hash": prev_hash,
    }
    entry_hash = _compute_entry_hash(hash_payload)

    doc = {
        **hash_payload,
        "entry_hash": entry_hash,
    }
    await db["audit_logs"].insert_one(doc)
    doc.pop("_id", None)
    return doc


async def verify_chain(db: AsyncIOMotorDatabase) -> ChainVerificationResult:
    """Verify sequence continuity, prev_hash linkage, and SHA-256 digests across audit_logs."""
    cursor = db["audit_logs"].find().sort("seq", 1)
    entries = await cursor.to_list(length=None)

    if not entries:
        return ChainVerificationResult(
            valid=True,
            total_entries=0,
            broken_at_seq=None,
            reason="Audit log is empty (no tampering detected).",
        )

    expected_prev_hash = GENESIS_HASH
    expected_seq = 1

    for entry in entries:
        seq = entry.get("seq")
        if seq != expected_seq:
            return ChainVerificationResult(
                valid=False,
                total_entries=len(entries),
                broken_at_seq=seq,
                reason=f"Sequence gap or mismatch: expected seq {expected_seq}, got {seq}.",
            )

        if entry.get("prev_hash") != expected_prev_hash:
            return ChainVerificationResult(
                valid=False,
                total_entries=len(entries),
                broken_at_seq=seq,
                reason=f"Broken prev_hash linkage at seq {seq}.",
            )

        recomputed_payload = {
            "seq": entry["seq"],
            "timestamp": entry["timestamp"],
            "actor_id": entry["actor_id"],
            "actor_role": entry["actor_role"],
            "agent": entry.get("agent"),
            "action": entry["action"],
            "resource": entry["resource"],
            "decision": entry["decision"],
            "reason": entry["reason"],
            "metadata": entry.get("metadata", {}),
            "prev_hash": entry["prev_hash"],
        }
        recomputed_hash = _compute_entry_hash(recomputed_payload)

        if entry.get("entry_hash") != recomputed_hash:
            return ChainVerificationResult(
                valid=False,
                total_entries=len(entries),
                broken_at_seq=seq,
                reason=f"Hash mismatch at seq {seq}: record was modified.",
            )

        expected_prev_hash = recomputed_hash
        expected_seq += 1

    return ChainVerificationResult(
        valid=True,
        total_entries=len(entries),
        broken_at_seq=None,
        reason="All audit log entries verified intact.",
    )
