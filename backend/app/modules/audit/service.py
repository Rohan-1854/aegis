"""Tamper-evident audit log.

Each event stores sha256(prev_hash + canonical event). Changing or deleting
any past row breaks the chain, which verify_chain() detects.
"""
from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Callable

from fastapi import Request
from sqlalchemy import JSON, bindparam, func, select
from sqlalchemy.orm import Session

from app.core.db import AuditEvent, utcnow
from app.core.security import client_ip

GENESIS = "0" * 64
# Serialises appends within a process. In Postgres, also take
# pg_advisory_xact_lock() inside the transaction so multiple workers can't fork the chain.
_chain_lock = threading.Lock()


def _digest(prev_hash: str, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def _payload(e: AuditEvent) -> dict:
    return {
        "user_id": e.user_id,
        "action": e.action,
        "outcome": e.outcome,
        "ip": e.ip,
        "user_agent": e.user_agent,
        "details": e.details,
        "created_at": e.created_at.replace(tzinfo=None).isoformat(),
    }


def record(
    db: Session,
    action: str,
    outcome: str,
    request: Request | None = None,
    user_id: str | None = None,
    details: dict | None = None,
    *,
    transition: Callable[[], str | None] | None = None,
) -> AuditEvent:
    # Finish mutations first. Never acquire the global audit lock while holding
    # business row locks. Only verify_chain recomputes the canonical Python digest.
    with _chain_lock:
        postgres = db.get_bind().dialect.name == "postgresql"
        if postgres:
            # Lock before the read so concurrent writers share a single chain.
            prev = db.scalar(select(func.aegis_audit_tip())) or GENESIS
        else:
            prev = db.scalar(select(AuditEvent.row_hash).order_by(AuditEvent.id.desc()).limit(1)) or GENESIS
        # Atomic transitions acquire business locks only after the audit lock.
        # A rejected transition raises before the success event is constructed.
        if transition is not None:
            principal = transition()
            if principal is not None:
                user_id = principal
        event = AuditEvent(
            user_id=user_id,
            action=action,
            outcome=outcome,
            ip=client_ip(request) if request else None,
            user_agent=((request.headers.get("user-agent") or "")[:256]) if request else None,
            details=details,
            created_at=utcnow(),
            prev_hash=prev,
        )
        event.row_hash = _digest(prev, _payload(event))
        if postgres:
            event.id = db.scalar(select(func.aegis_audit_append(
                event.user_id, event.action, event.outcome, event.ip, event.user_agent,
                bindparam("audit_details", event.details, type_=JSON(none_as_null=True)),
                event.created_at, event.prev_hash, event.row_hash,
            )))
        else:
            db.add(event)
        db.commit()
    _alert(db, event)  # outside the chain lock
    return event


def _alert(db: Session, event: AuditEvent) -> None:
    from app.modules.alerts.service import on_audit  # late import: alerts depends on audit models

    on_audit(db, event)


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Returns (ok, first_bad_id)."""
    prev = GENESIS
    for e in db.scalars(select(AuditEvent).order_by(AuditEvent.id)):
        if e.prev_hash != prev or _digest(prev, _payload(e)) != e.row_hash:
            return False, e.id
        prev = e.row_hash
    return True, None
