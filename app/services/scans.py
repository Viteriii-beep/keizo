"""Análisis guardados y verificaciones anónimas para el análisis profundo."""

from __future__ import annotations

import json
import secrets
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import utcnow
from ..models import Claim, Scan
from .verification import new_token

QUICK_SCAN_CACHE = timedelta(minutes=5)  # no se vuelve a analizar el mismo dominio a cada rato
CLAIM_TTL = timedelta(days=30)


def recent_quick_scan(db: Session, domain: str) -> Scan | None:
    return db.scalars(
        select(Scan)
        .where(Scan.domain == domain, Scan.kind == "quick", Scan.created_at >= utcnow() - QUICK_SCAN_CACHE)
        .order_by(Scan.created_at.desc())
        .limit(1)
    ).first()


def save_scan(db: Session, result: dict, visitor_id: str, *, internal: bool) -> Scan:
    scan = Scan(
        id=secrets.token_urlsafe(12),
        domain=result["domain"],
        kind=result["kind"],
        score=result["score"],
        grade=result["grade"],
        result_json=json.dumps(result, ensure_ascii=False),
        visitor_id=visitor_id,
        internal=internal,
    )
    db.add(scan)
    db.commit()
    return scan


def latest_claim(db: Session, visitor_id: str, domain: str) -> Claim | None:
    return db.scalars(
        select(Claim).where(Claim.visitor_id == visitor_id, Claim.domain == domain).order_by(Claim.created_at.desc()).limit(1)
    ).first()


def get_or_create_claim(db: Session, visitor_id: str, domain: str) -> tuple[Claim, bool]:
    claim = latest_claim(db, visitor_id, domain)
    if claim is not None:
        return claim, False
    claim = Claim(visitor_id=visitor_id, domain=domain, token=new_token())
    db.add(claim)
    db.commit()
    return claim, True


def claim_is_valid(claim: Claim | None) -> bool:
    return bool(claim and claim.verified_at and claim.verified_at >= utcnow() - CLAIM_TTL)


def mark_claim_verified(db: Session, claim: Claim, method: str) -> None:
    claim.verified_at = utcnow()
    claim.method = method
    db.commit()
