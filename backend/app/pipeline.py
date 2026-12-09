"""Assemblaggio del motore: strategie + catena di handler + osservatori."""
from __future__ import annotations

from typing import Optional

from .alerts.handlers import build_chain
from .alerts.observers import AlertObserver, AlertSubject
from .detection.base import DetectionStrategy
from .detection.strategies import (
    BlacklistStrategy,
    BruteForceStrategy,
    PayloadSignatureStrategy,
    PortScanStrategy,
    SynFloodStrategy,
)
from .engine import DetectionEngine


def default_strategies() -> list[DetectionStrategy]:
    """Crea l'insieme delle strategie di rilevamento incluse nel progetto."""
    return [
        PortScanStrategy(),
        SynFloodStrategy(),
        BruteForceStrategy(),
        PayloadSignatureStrategy(),
        BlacklistStrategy(),
    ]


def build_engine(
    observers: list[AlertObserver],
    strategies: Optional[list[DetectionStrategy]] = None,
    dedup_cooldown: float = 30.0,
) -> DetectionEngine:
    """Assembla il motore con le strategie predefinite e i componenti di gestione degli alert."""
    subject = AlertSubject()
    for observer in observers:
        subject.attach(observer)
    return DetectionEngine(
        strategies or default_strategies(), build_chain(subject, dedup_cooldown), subject
    )
