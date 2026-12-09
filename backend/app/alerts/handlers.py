"""Pipeline di elaborazione degli alert (pattern Chain of Responsibility).

Ogni handler può modificare l'alert e passarlo al successivo oppure interrompere la
catena restituendo None (alert scartato). Ordine:
    Validazione -> Deduplica -> Escalation -> Notifica (Observer)
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional

from ..models import Alert, Severity
from ..windows import KeyedWindow
from .observers import AlertSubject


class AlertHandler(ABC):
    """Definisce l'interfaccia e il collegamento tra gli elementi della catena di alert."""
    def __init__(self) -> None:
        """Funzione di supporto interna per init  ."""
        self._next: Optional[AlertHandler] = None

    def set_next(self, handler: "AlertHandler") -> "AlertHandler":
        """Implementa l'operazione set next del componente."""
        self._next = handler
        return handler

    def handle(self, alert: Alert) -> Optional[Alert]:
        """Implementa l'operazione handle del componente."""
        result = self.process(alert)
        if result is None or self._next is None:
            return result
        return self._next.handle(result)

    @abstractmethod
    def process(self, alert: Alert) -> Optional[Alert]:
        """Restituisce l'alert (eventualmente modificato) o None per fermare la catena."""


class ValidationHandler(AlertHandler):
    """Scarta alert incompleti."""

    def process(self, alert: Alert) -> Optional[Alert]:
        """Implementa l'operazione process del componente."""
        if not alert.rule or not alert.src_ip:
            return None
        return alert


class DeduplicationHandler(AlertHandler):
    """Scarta alert ripetuti (stessa regola, sorgente e destinazione) entro un tempo di cooldown."""

    def __init__(self, cooldown_seconds: float = 30.0) -> None:
        """Funzione di supporto interna per init  ."""
        super().__init__()
        self.cooldown = cooldown_seconds
        self.suppressed = 0
        self._last_seen: dict[tuple[str, str, str], float] = {}

    def process(self, alert: Alert) -> Optional[Alert]:
        """Implementa l'operazione process del componente."""
        key = (alert.rule, alert.src_ip, alert.dst_ip)
        last = self._last_seen.get(key)
        if last is not None and alert.timestamp - last < self.cooldown:
            self.suppressed += 1
            return None
        self._last_seen[key] = alert.timestamp
        if len(self._last_seen) > 5000:
            cutoff = alert.timestamp - self.cooldown
            self._last_seen = {k: t for k, t in self._last_seen.items() if t >= cutoff}
        return alert


class EscalationHandler(AlertHandler):
    """Alza di un livello la gravità se la stessa sorgente genera più alert in poco tempo."""

    def __init__(self, repeat_threshold: int = 3, window_seconds: float = 300.0) -> None:
        """Funzione di supporto interna per init  ."""
        super().__init__()
        self.repeat_threshold = repeat_threshold
        self.window = window_seconds
        self._history = KeyedWindow()

    def process(self, alert: Alert) -> Optional[Alert]:
        """Implementa l'operazione process del componente."""
        items = self._history.add(alert.src_ip, alert.timestamp, alert.rule, self.window)
        if len(items) >= self.repeat_threshold and alert.severity < Severity.CRITICAL:
            alert.details["escalated_from"] = alert.severity.label
            alert.details["escalation_reason"] = (
                f"{len(items)} alert da {alert.src_ip} negli ultimi {int(self.window)}s"
            )
            alert.severity = alert.severity.escalate()
        return alert


class NotificationHandler(AlertHandler):
    """Anello finale: avvisa tutti gli osservatori registrati."""

    def __init__(self, subject: AlertSubject) -> None:
        """Funzione di supporto interna per init  ."""
        super().__init__()
        self._subject = subject

    def process(self, alert: Alert) -> Optional[Alert]:
        """Implementa l'operazione process del componente."""
        self._subject.notify(alert)
        return alert


def build_chain(subject: AlertSubject, dedup_cooldown: float = 30.0) -> AlertHandler:
    """Costruisce e restituisce la catena ordinata di gestione degli alert."""
    head = ValidationHandler()
    head.set_next(DeduplicationHandler(dedup_cooldown)).set_next(EscalationHandler()).set_next(
        NotificationHandler(subject)
    )
    return head
