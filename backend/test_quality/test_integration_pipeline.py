"""Integration testing (FR-01, FR-09..FR-13, NFR-08):
Verifica del flusso completo dal motore al salvataggio sul database configurato
(SQLite o PostgreSQL via SECURENET_DB_URL) e alla trasmissione WebSocket.
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.models import NetworkEvent

ADMIN = {"username": "admin", "password": "password-di-test-1"}


def _auth_headers(client: TestClient) -> dict[str, str]:
    """Funzione di supporto interna per auth headers."""
    r = client.post("/api/auth/login", json=ADMIN)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_full_flow_engine_to_db_rest_and_websocket():
    """Verifica il comportamento atteso: full flow engine to db rest and websocket."""
    from app.main import app, engine

    with TestClient(app) as client:
        headers = _auth_headers(client)
        token = headers["Authorization"].split()[1]
        client.delete("/api/alerts", headers=headers)

        with client.websocket_connect("/ws/live") as ws:
            ws.send_json({"type": "auth", "token": token})
            assert ws.receive_json()["type"] == "ready"
            assert ws.receive_json()["type"] == "stats"

            ev = NetworkEvent(
                timestamp=1700001000.0,
                src_ip="198.51.100.66",
                dst_ip="10.0.0.5",
                protocol="TCP",
                src_port=51234,
                dst_port=443,
                flags="S",
                length=64,
                payload="",
            )
            engine.process_event(ev)

            ws_msg = ws.receive_json()
            assert ws_msg["type"] == "alert"
            assert ws_msg["data"]["rule"] == "blacklist"
            assert ws_msg["data"]["src_ip"] == "198.51.100.66"
            assert ws_msg["data"]["id"] is not None

        res = client.get("/api/alerts", params={"rule": "blacklist", "src_ip": "198.51.100.66"}, headers=headers)
        assert res.status_code == 200
        body = res.json()
        assert body["total"] >= 1
        assert any(item["id"] == ws_msg["data"]["id"] for item in body["items"])

        stats = client.get("/api/stats", headers=headers).json()
        assert stats["total"] >= 1
        assert stats["by_rule"].get("blacklist", 0) >= 1

        tl = client.get("/api/stats/timeline", params={"range": "1h"}, headers=headers).json()
        assert len(tl["buckets"]) == 12