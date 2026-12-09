"""Osservatori degli alert (pattern Observer).

Il Subject notifica gli osservatori nell'ordine di registrazione: DatabaseObserver
va registrato per primo, così assegna l'id all'alert prima che gli altri lo usino.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any, Callable

from ..database import AlertRecord
from ..models import Alert

logger = logging.getLogger("securenet.alerts")


class AlertObserver(ABC):
    """Definisce l’interfaccia comune degli osservatori degli alert."""

    @abstractmethod
    def update(self, alert: Alert) -> None:
        """Chiamato per ogni nuovo alert."""


class AlertSubject:
    """Mantiene gli osservatori registrati e li notifica quando arriva un alert."""
    def __init__(self) -> None:
        """Funzione di supporto interna per init  ."""
        self._observers: list[AlertObserver] = []

    def attach(self, observer: AlertObserver) -> None:
        """Implementa l'operazione attach del componente."""
        self._observers.append(observer)

    def detach(self, observer: AlertObserver) -> None:
        """Implementa l'operazione detach del componente."""
        self._observers.remove(observer)

    def notify(self, alert: Alert) -> None:
        """Implementa l'operazione notify del componente."""
        for observer in list(self._observers):
            try:
                observer.update(alert)
            except Exception:  # un osservatore difettoso non deve bloccare gli altri
                logger.exception("Osservatore %s fallito", type(observer).__name__)


class DatabaseObserver(AlertObserver):
    """Salva l'alert nello storico."""

    def __init__(self, session_factory: Callable[[], Any]) -> None:
        """Funzione di supporto interna per init  ."""
        self._session_factory = session_factory

    def update(self, alert: Alert) -> None:
        """Implementa l'operazione update del componente."""
        with self._session_factory() as session:
            record = AlertRecord(
                ts=alert.timestamp,
                rule=alert.rule,
                severity=int(alert.severity),
                src_ip=alert.src_ip,
                dst_ip=alert.dst_ip,
                description=alert.description,
                details=alert.details,
            )
            session.add(record)
            session.commit()
            alert.id = record.id


class WebSocketObserver(AlertObserver):
    """Invia l'alert ai client collegati via WebSocket."""

    def __init__(self, manager: Any) -> None:
        """Funzione di supporto interna per init  ."""
        self._manager = manager

    def update(self, alert: Alert) -> None:
        """Implementa l'operazione update del componente."""
        self._manager.broadcast_threadsafe({"type": "alert", "data": alert.to_dict()})


class LogObserver(AlertObserver):
    """Raggruppa i dati e le operazioni relativi a LogObserver."""
    def update(self, alert: Alert) -> None:
        """Implementa l'operazione update del componente."""
        logger.warning(
            "[%s] %s | %s -> %s | %s",
            alert.severity.label.upper(),
            alert.rule,
            alert.src_ip,
            alert.dst_ip,
            alert.description,
        )


class ListObserver(AlertObserver):
    """Raccoglie gli alert in memoria (utile nei test)."""

    def __init__(self) -> None:
        """Funzione di supporto interna per init  ."""
        self.alerts: list[Alert] = []

    def update(self, alert: Alert) -> None:
        """Implementa l'operazione update del componente."""
        self.alerts.append(alert)
