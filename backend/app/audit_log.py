import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog


def hash_actor(secret_or_key: str | None) -> str:
    value = (secret_or_key or "anonymous").strip()
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def extract_client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        first_hop = forwarded_for.split(",")[0].strip()
        if first_hop:
            return first_hop[:64]
    return request.client.host if request.client else "unknown"


def record_audit_event(
    db: Session,
    *,
    request: Request | None = None,
    actor_token: str | None = None,
    action: str,
    outcome: str = "allowed",
    hostname: str | None = None,
    scan_id: str | None = None,
    detail: str,
    metadata: dict[str, Any] | None = None,
    jsonl_path: Path | None = None,
) -> AuditLog:
    entry = AuditLog(
        id=str(uuid4()),
        created_at=datetime.now(timezone.utc),
        actor_hash=hash_actor(actor_token),
        client_ip=extract_client_ip(request) if request is not None else "worker",
        action=action,
        outcome=outcome,
        hostname=hostname,
        scan_id=scan_id,
        detail=detail,
        metadata_json=metadata,
    )
    db.add(entry)
    db.flush()

    if jsonl_path is not None:
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "id": entry.id,
            "timestamp": entry.created_at.isoformat(),
            "actor_hash": entry.actor_hash,
            "client_ip": entry.client_ip,
            "action": entry.action,
            "outcome": entry.outcome,
            "hostname": entry.hostname,
            "scan_id": entry.scan_id,
            "detail": entry.detail,
            "metadata": entry.metadata_json,
        }
        with jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")

    return entry