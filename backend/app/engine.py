"""Motore di rilevamento: applica le strategie a ogni evento e inoltra le detection alla catena."""
from __future__ import annotations

import logging
import threading
import time
from collections import Counter, deque
from typing import Any, Optional

from .alerts.handlers import AlertHandler
from .alerts.observers import AlertSubject
from .detection.base import DetectionStrategy
from .models import Alert, NetworkEvent

logger = logging.getLogger("securenet.engine")


class DetectionEngine:
    """Coordina le strategie attive e trasforma gli eventi in alert."""
    def __init__(
        self,
        strategies: list[DetectionStrategy],
        chain: AlertHandler,
        subject: Optional[AlertSubject] = None,
    ) -> None:
        """Funzione di supporto interna per init  ."""
        self._strategies = {s.name: s for s in strategies}
        self._chain = chain
        self.subject = subject or AlertSubject()
        self._lock = threading.RLock()
        self._started = time.time()
        self._events_total = 0
        self._alerts_total = 0
        self._per_second: Counter[int] = Counter()
        self._protocols: Counter[str] = Counter()
        self._recent: deque[dict[str, Any]] = deque(maxlen=25)

    # --- gestione strategie -------------------------------------------------
    @property
    def strategies(self) -> list[DetectionStrategy]:
        """Implementa l'operazione strategies del componente."""
        return list(self._strategies.values())

    def get_strategy(self, name: str) -> DetectionStrategy:
        """Implementa l'operazione get strategy del componente."""
        return self._strategies[name]

    def update_detector(
        self, name: str, enabled: Optional[bool] = None, params: Optional[dict[str, Any]] = None
    ) -> DetectionStrategy:
        """Implementa l'operazione update detector del componente."""
        with self._lock:
            strategy = self._strategies[name]
            if params:
                strategy.configure(**params)
            if enabled is not None:
                strategy.enabled = bool(enabled)
            return strategy

    # --- elaborazione ---------------------------------------------------------
    def process_event(self, event: NetworkEvent) -> None:
        """Implementa l'operazione process event del componente."""
        with self._lock:
            self._count(event)
            for strategy in self._strategies.values():
                if not strategy.enabled:
                    continue
                try:
                    detection = strategy.analyze(event)
                except Exception:
                    logger.exception("Strategia %s fallita", strategy.name)
                    continue
                if detection is None:
                    continue
                alert = Alert(
                    rule=detection.rule,
                    severity=detection.severity,
                    description=detection.description,
                    src_ip=detection.src_ip,
                    dst_ip=detection.dst_ip,
                    timestamp=event.timestamp,
                    details=dict(detection.details),
                )
                if self._chain.handle(alert) is not None:
                    self._alerts_total += 1

    def _count(self, event: NetworkEvent) -> None:
        """Funzione di supporto interna per count."""
        now = int(time.time())
        self._events_total += 1
        self._per_second[now] += 1
        self._protocols[event.protocol] += 1
        self._recent.appendleft(event.to_dict())
        if len(self._per_second) > 12:
            for sec in [s for s in self._per_second if s < now - 10]:
                del self._per_second[sec]

    def snapshot(self) -> dict[str, Any]:
        """Implementa l'operazione snapshot del componente."""
        with self._lock:
            now = int(time.time())
            recent_total = sum(n for sec, n in self._per_second.items() if sec >= now - 5)
            return {
                "uptime_seconds": int(time.time() - self._started),
                "events_total": self._events_total,
                "alerts_total": self._alerts_total,
                "events_per_sec": round(recent_total / 5, 1),
                "protocols": dict(self._protocols),
                "recent_events": list(self._recent),
            }
