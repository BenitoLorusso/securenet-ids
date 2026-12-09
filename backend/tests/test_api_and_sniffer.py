"""Test end-to-end delle API e della conversione dei pacchetti acquisiti con Scapy."""
import time

import pytest
from fastapi.testclient import TestClient

ADMIN = {"username": "admin", "password": "password-di-test-1"}


def login(client, creds=ADMIN):
    """Implementa l'operazione login del componente."""
    r = client.post("/api/auth/login", json=creds)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_api_end_to_end():
    """Verifica il comportamento atteso: api end to end."""
    from app.main import app

    with TestClient(app) as client:
        assert client.get("/api/health").json()["status"] == "ok"
        h = login(client)

        detectors = client.get("/api/detectors", headers=h).json()
        assert {d["name"] for d in detectors} >= {"port_scan", "syn_flood", "brute_force"}

        r = client.patch("/api/detectors/port_scan", json={"params": {"threshold": 20}}, headers=h)
        assert r.status_code == 200 and r.json()["params"]["threshold"] == 20
        assert client.patch("/api/detectors/port_scan", json={"params": {"threshold": "x"}}, headers=h).status_code == 422
        assert client.patch("/api/detectors/inesistente", json={"enabled": False}, headers=h).status_code == 404
        client.patch("/api/detectors/port_scan", json={"params": {"threshold": 15}}, headers=h)

        assert client.post("/api/simulate/blacklisted_ip", headers=h).status_code == 202
        assert client.post("/api/simulate/inesistente", headers=h).status_code == 404

        deadline = time.time() + 10
        items = []
        while time.time() < deadline and not items:
            items = client.get("/api/alerts", params={"rule": "blacklist"}, headers=h).json()["items"]
            time.sleep(0.2)
        assert items and items[0]["src_ip"] == "198.51.100.66"

        summary = client.get("/api/stats", headers=h).json()
        assert summary["total"] >= 1 and "blacklist" in summary["by_rule"]

        timeline = client.get("/api/stats/timeline", params={"range": "1h"}, headers=h).json()
        assert len(timeline["buckets"]) == 12
        assert sum(b["high"] + b["critical"] + b["medium"] + b["low"] for b in timeline["buckets"]) >= 1

        token = h["Authorization"].split()[1]
        with client.websocket_connect("/ws/live") as ws:
            ws.send_json({"type": "auth", "token": token})
            assert ws.receive_json()["type"] == "ready"
            assert ws.receive_json()["type"] == "stats"


def test_scapy_packet_conversion():
    """Verifica il comportamento atteso: scapy packet conversion."""
    pytest.importorskip("scapy")
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Raw

    from app.capture.sniffer import packet_to_event

    syn = IP(src="203.0.113.7", dst="10.0.0.5") / TCP(sport=44444, dport=22, flags="S")
    event = packet_to_event(syn)
    assert (event.src_ip, event.dst_port, event.flags, event.protocol) == ("203.0.113.7", 22, "S", "TCP")

    http = IP(src="1.2.3.4", dst="10.0.0.5") / TCP(dport=80, flags="PA") / Raw(load=b"GET /?q=<script> HTTP/1.1")
    assert "<script>" in packet_to_event(http).payload

    dns = IP(src="1.2.3.4", dst="10.0.0.8") / UDP(dport=53)
    assert packet_to_event(dns).protocol == "UDP"
