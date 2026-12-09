"""Fault injection (NFR-06):
Introduzione controllata di eccezioni in strategie e observer per verificare
la continuità operativa e la registrazione dell'errore nei log.
"""
from __future__ import annotations

import logging

from app.alerts.handlers import AlertHandler
from app.alerts.observers import AlertObserver, AlertSubject, ListObserver
from app.detection.base import DetectionStrategy
from app.engine import DetectionEngine
from app.models import Alert, Detection, NetworkEvent, Severity


class ExplodingStrategy(DetectionStrategy):
    """Raggruppa i dati e le operazioni relativi a ExplodingStrategy."""
    name = "exploding_rule"
    label = "Exploding"
    description = "Solleva eccezione in analyze"
    default_params = {}

    def analyze(self, event: NetworkEvent):
        """Implementa l'operazione analyze del componente."""
        raise RuntimeError("Errore simulato in strategia")


class HealthyStrategy(DetectionStrategy):
    """Raggruppa i dati e le operazioni relativi a HealthyStrategy."""
    name = "healthy_rule"
    label = "Healthy"
    description = "Rileva IP di test"
    default_params = {}

    def analyze(self, event: NetworkEvent):
        """Implementa l'operazione analyze del componente."""
        if event.src_ip == "198.51.100.99":
            return Detection(
                rule=self.name,
                severity=Severity.HIGH,
                description="IP sospetto rilevato",
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                details={"reason": "fault_test"},
            )
        return None


class ExplodingObserver(AlertObserver):
    """Raggruppa i dati e le operazioni relativi a ExplodingObserver."""
    def update(self, alert: Alert) -> None:
        """Implementa l'operazione update del componente."""
        raise OSError("Errore simulato in observer")


def test_strategy_exception_does_not_halt_engine_and_logs_error(caplog):
    """Verifica il comportamento atteso: strategy exception does not halt engine and logs error."""
    sink = ListObserver()
    subject = AlertSubject()
    subject.attach(sink)

    class PassThrough(AlertHandler):
        """Raggruppa i dati e le operazioni relativi a PassThrough."""
        def process(self, alert: Alert):
            """Implementa l'operazione process del componente."""
            subject.notify(alert)
            return alert

    engine = DetectionEngine(
        strategies=[ExplodingStrategy(), HealthyStrategy()],
        chain=PassThrough(),
        subject=subject,
    )
    ev = NetworkEvent(
        timestamp=100.0,
        src_ip="198.51.100.99",
        dst_ip="10.0.0.5",
        protocol="TCP",
        dst_port=80,
        flags="S",
    )

    with caplog.at_level(logging.ERROR, logger="securenet.engine"):
        engine.process_event(ev)

    assert len(sink.alerts) == 1
    assert sink.alerts[0].rule == "healthy_rule"
    assert any("Strategia exploding_rule fallita" in rec.message for rec in caplog.records)


def test_observer_exception_does_not_block_other_observers_and_logs_error(caplog):
    """Verifica il comportamento atteso: observer exception does not block other observers and logs error."""
    sink = ListObserver()
    subject = AlertSubject()
    subject.attach(ExplodingObserver())
    subject.attach(sink)

    alert = Alert(
        rule="blacklist",
        severity=Severity.HIGH,
        description="Test observer fault",
        src_ip="198.51.100.66",
        dst_ip="10.0.0.5",
        timestamp=200.0,
    )

    with caplog.at_level(logging.ERROR, logger="securenet.alerts"):
        subject.notify(alert)

    assert len(sink.alerts) == 1
    assert any("Osservatore ExplodingObserver fallito" in rec.message for rec in caplog.records)