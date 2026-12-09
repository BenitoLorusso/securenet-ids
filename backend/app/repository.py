"""Query sullo storico alert (filtri, statistiche, serie temporale)."""
from __future__ import annotations

import time
from typing import Any, Optional

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .database import AlertRecord
from .models import Severity, iso

SEVERITY_BY_LABEL = {s.label: int(s) for s in Severity}

# range -> (durata totale in secondi, ampiezza del bucket in secondi)
TIMELINE_RANGES = {"1h": (3600, 300), "24h": (86400, 3600), "7d": (604800, 86400)}


def record_to_dict(rec: AlertRecord) -> dict[str, Any]:
    """Converte un record ORM in un dizionario serializzabile per le API."""
    return {
        "id": rec.id,
        "ts": rec.ts,
        "timestamp": iso(rec.ts),
        "rule": rec.rule,
        "severity": Severity(rec.severity).label,
        "severity_level": rec.severity,
        "src_ip": rec.src_ip,
        "dst_ip": rec.dst_ip,
        "description": rec.description,
        "details": rec.details or {},
    }


def _filtered(severity: Optional[str], rule: Optional[str], src_ip: Optional[str], since: Optional[float]):
    """Applica allo storico i filtri di ricerca richiesti."""
    stmt = select(AlertRecord)
    if severity:
        stmt = stmt.where(AlertRecord.severity == SEVERITY_BY_LABEL[severity])
    if rule:
        stmt = stmt.where(AlertRecord.rule == rule)
    if src_ip:
        stmt = stmt.where(AlertRecord.src_ip.contains(src_ip))
    if since:
        stmt = stmt.where(AlertRecord.ts >= since)
    return stmt


def query_alerts(
    session: Session,
    *,
    severity: Optional[str] = None,
    rule: Optional[str] = None,
    src_ip: Optional[str] = None,
    since: Optional[float] = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[int, list[dict[str, Any]]]:
    """Recupera gli alert applicando filtri e paginazione."""
    base = _filtered(severity, rule, src_ip, since)
    total = session.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = session.scalars(
        base.order_by(AlertRecord.ts.desc(), AlertRecord.id.desc()).limit(limit).offset(offset)
    ).all()
    return total, [record_to_dict(r) for r in rows]


def summary(session: Session) -> dict[str, Any]:
    """Calcola le statistiche aggregate dello storico degli alert."""
    total = session.scalar(select(func.count(AlertRecord.id))) or 0
    by_severity = {s.label: 0 for s in Severity}
    for level, n in session.execute(
        select(AlertRecord.severity, func.count()).group_by(AlertRecord.severity)
    ):
        by_severity[Severity(level).label] = n
    by_rule = {
        rule: n
        for rule, n in session.execute(
            select(AlertRecord.rule, func.count()).group_by(AlertRecord.rule).order_by(func.count().desc())
        )
    }
    top_sources = [
        {"src_ip": ip, "count": n}
        for ip, n in session.execute(
            select(AlertRecord.src_ip, func.count())
            .group_by(AlertRecord.src_ip)
            .order_by(func.count().desc())
            .limit(5)
        )
    ]
    last_24h = (
        session.scalar(select(func.count(AlertRecord.id)).where(AlertRecord.ts >= time.time() - 86400)) or 0
    )
    return {
        "total": total,
        "last_24h": last_24h,
        "by_severity": by_severity,
        "by_rule": by_rule,
        "top_sources": top_sources,
    }


def timeline(session: Session, range_key: str) -> dict[str, Any]:
    """Costruisce la serie temporale degli alert raggruppati per gravità."""
    span, step = TIMELINE_RANGES[range_key]
    end = (int(time.time()) // step + 1) * step
    start = end - span
    n = span // step
    buckets = [
        {"ts": start + i * step, "timestamp": iso(start + i * step), **{s.label: 0 for s in Severity}}
        for i in range(n)
    ]
    for ts, level in session.execute(
        select(AlertRecord.ts, AlertRecord.severity).where(AlertRecord.ts >= start)
    ):
        idx = int((ts - start) // step)
        if 0 <= idx < n:
            buckets[idx][Severity(level).label] += 1
    return {"range": range_key, "bucket_seconds": step, "buckets": buckets}


def clear_alerts(session: Session) -> int:
    """Elimina i record di alert presenti nello storico."""
    result = session.execute(delete(AlertRecord))
    session.commit()
    return result.rowcount or 0
