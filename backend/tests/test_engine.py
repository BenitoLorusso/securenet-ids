"""Test unitari del motore, delle strategie e della pipeline di gestione degli alert."""
import pytest

from app.alerts.handlers import DeduplicationHandler, EscalationHandler
from app.alerts.observers import AlertObserver, AlertSubject, ListObserver
from app.models import Alert, NetworkEvent, Severity
from app.pipeline import build_engine


def ev(src="203.0.113.9", dst="10.0.0.5", dport=80, flags="S", payload="", ts=1000.0, proto="TCP"):
    """Implementa l'operazione ev del componente."""
    return NetworkEvent(timestamp=ts, src_ip=src, dst_ip=dst, protocol=proto, src_port=50000,
                        dst_port=dport, flags=flags, payload=payload)


@pytest.fixture
def setup():
    """Implementa l'operazione setup del componente."""
    sink = ListObserver()
    return build_engine([sink]), sink


# --- Strategy ---------------------------------------------------------------
def test_port_scan_detected(setup):
    """Verifica il comportamento atteso: port scan detected."""
    engine, sink = setup
    for i in range(15):
        engine.process_event(ev(dport=1000 + i, ts=1000 + i * 0.1))
    assert [a.rule for a in sink.alerts] == ["port_scan"]
    assert sink.alerts[0].details["distinct_ports"] == 15


def test_port_scan_below_threshold_ignored(setup):
    """Verifica il comportamento atteso: port scan below threshold ignored."""
    engine, sink = setup
    for i in range(14):
        engine.process_event(ev(dport=1000 + i, ts=1000 + i * 0.1))
    assert sink.alerts == []


def test_syn_flood_detected(setup):
    """Verifica il comportamento atteso: syn flood detected."""
    engine, sink = setup
    for i in range(100):
        engine.process_event(ev(ts=1000 + i * 0.01))
    assert [a.rule for a in sink.alerts] == ["syn_flood"]


def test_brute_force_detected(setup):
    """Verifica il comportamento atteso: brute force detected."""
    engine, sink = setup
    for i in range(10):
        engine.process_event(ev(dst="10.0.0.22", dport=22, ts=1000 + i))
    assert [a.rule for a in sink.alerts] == ["brute_force"]


@pytest.mark.parametrize(
    "payload,signature",
    [
        ("GET /login?user=admin%27%20OR%20%271%27%3D%271 HTTP/1.1", "sql_injection"),
        ("GET /?q=<script>alert(1)</script> HTTP/1.1", "xss"),
        ("GET /../../etc/passwd HTTP/1.1", "path_traversal"),
        ("GET /ping?host=8.8.8.8;cat /etc/passwd HTTP/1.1", "command_injection"),
    ],
)
def test_payload_signatures(setup, payload, signature):
    """Verifica il comportamento atteso: payload signatures."""
    engine, sink = setup
    engine.process_event(ev(flags="PA", payload=payload))
    assert sink.alerts[0].details["signature"] == signature


def test_clean_http_not_flagged(setup):
    """Verifica il comportamento atteso: clean http not flagged."""
    engine, sink = setup
    engine.process_event(ev(flags="PA", payload="GET /index.html HTTP/1.1\r\nHost: shop.local"))
    assert sink.alerts == []


def test_blacklist(setup):
    """Verifica il comportamento atteso: blacklist."""
    engine, sink = setup
    engine.process_event(ev(src="198.51.100.66", flags="A"))
    assert [a.rule for a in sink.alerts] == ["blacklist"]


def test_strategy_can_be_disabled_and_configured(setup):
    """Verifica il comportamento atteso: strategy can be disabled and configured."""
    engine, sink = setup
    engine.update_detector("blacklist", enabled=False)
    engine.process_event(ev(src="198.51.100.66"))
    assert sink.alerts == []

    engine.update_detector("blacklist", enabled=True, params={"ips": ["192.0.2.1"]})
    engine.process_event(ev(src="192.0.2.1", ts=2000))
    assert [a.rule for a in sink.alerts] == ["blacklist"]


def test_invalid_params_rejected(setup):
    """Verifica il comportamento atteso: invalid params rejected."""
    engine, _ = setup
    with pytest.raises(ValueError):
        engine.update_detector("port_scan", params={"threshold": "abc"})
    with pytest.raises(ValueError):
        engine.update_detector("port_scan", params={"nope": 1})
    with pytest.raises(ValueError):
        engine.update_detector("payload_signature", params={"signatures": ["boh"]})


# --- Chain of Responsibility ------------------------------------------------
def make_alert(rule="r", src="1.1.1.1", dst="2.2.2.2", ts=0.0, severity=Severity.MEDIUM):
    """Implementa l'operazione make alert del componente."""
    return Alert(rule=rule, severity=severity, description="d", src_ip=src, dst_ip=dst, timestamp=ts)


def test_deduplication_drops_repeats_within_cooldown():
    """Verifica il comportamento atteso: deduplication drops repeats within cooldown."""
    handler = DeduplicationHandler(cooldown_seconds=30)
    assert handler.handle(make_alert(ts=0)) is not None
    assert handler.handle(make_alert(ts=10)) is None
    assert handler.handle(make_alert(ts=31)) is not None
    assert handler.suppressed == 1


def test_escalation_raises_severity_for_repeat_offenders():
    """Verifica il comportamento atteso: escalation raises severity for repeat offenders."""
    handler = EscalationHandler(repeat_threshold=3, window_seconds=300)
    results = [handler.handle(make_alert(rule=f"r{i}", ts=i)) for i in range(3)]
    assert [a.severity for a in results] == [Severity.MEDIUM, Severity.MEDIUM, Severity.HIGH]
    assert results[2].details["escalated_from"] == "medium"


def test_escalation_never_exceeds_critical():
    """Verifica il comportamento atteso: escalation never exceeds critical."""
    handler = EscalationHandler(repeat_threshold=1)
    alert = handler.handle(make_alert(severity=Severity.CRITICAL))
    assert alert.severity == Severity.CRITICAL


def test_pipeline_deduplicates_repeated_detections(setup):
    """Verifica il comportamento atteso: pipeline deduplicates repeated detections."""
    engine, sink = setup
    for i in range(2):
        engine.process_event(ev(src="198.51.100.66", flags="A", ts=1000 + i))
    assert len(sink.alerts) == 1


# --- Observer ---------------------------------------------------------------
def test_failing_observer_does_not_block_others():
    """Verifica il comportamento atteso: failing observer does not block others."""
    class Boom(AlertObserver):
        """Raggruppa i dati e le operazioni relativi a Boom."""
        def update(self, alert):
            """Implementa l'operazione update del componente."""
            raise RuntimeError("boom")

    subject, sink = AlertSubject(), ListObserver()
    subject.attach(Boom())
    subject.attach(sink)
    subject.notify(make_alert())
    assert len(sink.alerts) == 1


def test_observer_can_be_detached():
    """Verifica il comportamento atteso: observer can be detached."""
    subject, sink = AlertSubject(), ListObserver()
    subject.attach(sink)
    subject.detach(sink)
    subject.notify(make_alert())
    assert sink.alerts == []
