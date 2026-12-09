"""Unit testing di qualità (FR-02..FR-06, NFR-05):
- Verifica isolata di singoli handler della pipeline
- Verifica delle strategie di rilevamento su pacchetti validi, malformati e in whitelist
- Controllo della struttura di explainability (rule, severity, description, details)
"""
from __future__ import annotations

from app.alerts.handlers import (
    DeduplicationHandler,
    EscalationHandler,
    NotificationHandler,
    ValidationHandler,
)
from app.alerts.observers import AlertSubject, ListObserver
from app.detection.strategies import (
    BlacklistStrategy,
    BruteForceStrategy,
    PayloadSignatureStrategy,
    PortScanStrategy,
    SynFloodStrategy,
)
from app.models import Alert, NetworkEvent, Severity


def _ev(
    src: str = "203.0.113.10",
    dst: str = "10.0.0.5",
    proto: str = "TCP",
    sport: int | None = 50000,
    dport: int | None = 80,
    flags: str = "S",
    payload: str = "",
    ts: float = 1700000000.0,
) -> NetworkEvent:
    """Funzione di supporto interna per ev."""
    return NetworkEvent(
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        protocol=proto,
        src_port=sport,
        dst_port=dport,
        flags=flags,
        length=len(payload) + 60,
        payload=payload,
    )


def _assert_explainability(det) -> None:
    """Funzione di supporto interna per assert explainability."""
    assert det is not None
    assert isinstance(det.rule, str) and det.rule
    assert isinstance(det.severity, Severity)
    assert isinstance(det.description, str) and len(det.description) > 10
    assert isinstance(det.details, dict) and len(det.details) >= 1


def test_strategies_malformed_and_whitelist_packets():
    """Verifica il comportamento atteso: strategies malformed and whitelist packets."""
    port_scan = PortScanStrategy(threshold=3, window_seconds=10)
    syn_flood = SynFloodStrategy(threshold=3, window_seconds=5)
    brute = BruteForceStrategy(threshold=2, window_seconds=30, auth_ports=[22])
    sig = PayloadSignatureStrategy()
    blacklist = BlacklistStrategy(ips=["198.51.100.66"])

    # Pacchetto malformato / privo di porta o protocollo utile
    malformed = _ev(src="", dst="", proto="OTHER", sport=None, dport=None, flags="", payload="")
    assert port_scan.analyze(malformed) is None
    assert syn_flood.analyze(malformed) is None
    assert brute.analyze(malformed) is None
    assert sig.analyze(malformed) is None
    assert blacklist.analyze(malformed) is None

    # Pacchetto "in whitelist" (IP non in blacklist, porta non auth, payload benigno)
    whitelisted = _ev(
        src="192.168.1.50",
        dst="10.0.0.5",
        proto="TCP",
        dport=443,
        flags="A",
        payload="GET /health HTTP/1.1\r\nHost: app.local",
    )
    assert sig.analyze(whitelisted) is None
    assert blacklist.analyze(whitelisted) is None
    assert brute.analyze(whitelisted) is None


def test_explainability_tuple_for_all_strategies():
    """Verifica il comportamento atteso: explainability tuple for all strategies."""
    ps = PortScanStrategy(threshold=2, window_seconds=10)
    assert ps.analyze(_ev(dport=80, ts=100.0)) is None
    det_ps = ps.analyze(_ev(dport=81, ts=101.0))
    _assert_explainability(det_ps)
    assert det_ps.details["distinct_ports"] == 2
    assert "sample_ports" in det_ps.details

    sf = SynFloodStrategy(threshold=2, window_seconds=5)
    assert sf.analyze(_ev(dport=80, flags="S", ts=200.0)) is None
    det_sf = sf.analyze(_ev(dport=80, flags="S", ts=201.0))
    _assert_explainability(det_sf)
    assert det_sf.details["syn_count"] == 2

    bf = BruteForceStrategy(threshold=2, window_seconds=30, auth_ports=[22])
    assert bf.analyze(_ev(dst="10.0.0.22", dport=22, flags="S", ts=300.0)) is None
    det_bf = bf.analyze(_ev(dst="10.0.0.22", dport=22, flags="S", ts=301.0))
    _assert_explainability(det_bf)
    assert det_bf.details["attempts"] == 2
    assert det_bf.details["dst_port"] == 22

    sig = PayloadSignatureStrategy()
    det_sig = sig.analyze(_ev(flags="PA", payload="GET /?q=<script>alert(1)</script> HTTP/1.1"))
    _assert_explainability(det_sig)
    assert det_sig.details["signature"] == "xss"
    assert "match" in det_sig.details

    bl = BlacklistStrategy(ips=["198.51.100.66"])
    det_bl = bl.analyze(_ev(src="198.51.100.66", flags="S"))
    _assert_explainability(det_bl)
    assert det_bl.details["protocol"] == "TCP"


def test_validation_handler_isolated():
    """Verifica il comportamento atteso: validation handler isolated."""
    vh = ValidationHandler()
    invalid = Alert(rule="", severity=Severity.LOW, description="x", src_ip="", dst_ip="10.0.0.5", timestamp=1.0)
    valid = Alert(rule="blacklist", severity=Severity.HIGH, description="ok", src_ip="198.51.100.66", dst_ip="10.0.0.5", timestamp=1.0)
    assert vh.process(invalid) is None
    assert vh.process(valid) is valid


def test_deduplication_handler_isolated():
    """Verifica il comportamento atteso: deduplication handler isolated."""
    dh = DeduplicationHandler(cooldown_seconds=30.0)
    a1 = Alert(rule="port_scan", severity=Severity.MEDIUM, description="d", src_ip="1.1.1.1", dst_ip="2.2.2.2", timestamp=100.0)
    a2 = Alert(rule="port_scan", severity=Severity.MEDIUM, description="d", src_ip="1.1.1.1", dst_ip="2.2.2.2", timestamp=115.0)
    a3 = Alert(rule="port_scan", severity=Severity.MEDIUM, description="d", src_ip="1.1.1.1", dst_ip="2.2.2.2", timestamp=131.0)
    assert dh.process(a1) is a1
    assert dh.process(a2) is None
    assert dh.process(a3) is a3


def test_escalation_handler_isolated():
    """Verifica il comportamento atteso: escalation handler isolated."""
    eh = EscalationHandler(repeat_threshold=3, window_seconds=300.0)
    for i in range(2):
        a = Alert(rule=f"r{i}", severity=Severity.MEDIUM, description="d", src_ip="9.9.9.9", dst_ip="2.2.2.2", timestamp=10.0 + i)
        res = eh.process(a)
        assert res.severity == Severity.MEDIUM
    a3 = Alert(rule="r2", severity=Severity.MEDIUM, description="d", src_ip="9.9.9.9", dst_ip="2.2.2.2", timestamp=12.0)
    res3 = eh.process(a3)
    assert res3.severity == Severity.HIGH
    assert res3.details["escalated_from"] == "medium"


def test_notification_handler_isolated():
    """Verifica il comportamento atteso: notification handler isolated."""
    subject = AlertSubject()
    sink = ListObserver()
    subject.attach(sink)
    nh = NotificationHandler(subject)
    a = Alert(rule="blacklist", severity=Severity.HIGH, description="d", src_ip="198.51.100.66", dst_ip="10.0.0.5", timestamp=50.0)
    assert nh.process(a) is a
    assert len(sink.alerts) == 1