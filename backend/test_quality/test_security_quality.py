"""Test di sicurezza (NFR-11):
- Verifica del rifiuto (HTTP 401/403 e WS 4401)
- Controllo dell'assenza di payload grezzi nel database
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from app.database import AlertRecord, SessionLocal, init_db
from app.main import app, engine
from app.models import NetworkEvent

ADMIN = {"username": "admin", "password": "password-di-test-1"}


def _login(client: TestClient, creds: dict[str, str]) -> dict[str, str]:
    """Funzione di supporto interna per login."""
    r = client.post("/api/auth/login", json=creds)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['token']}"}


@pytest.mark.parametrize(
    "method,path",
    [
        ("get", "/api/alerts"),
        ("get", "/api/stats"),
        ("get", "/api/stats/timeline"),
        ("get", "/api/detectors"),
        ("get", "/api/capture"),
        ("get", "/api/users"),
        ("delete", "/api/alerts"),
        ("post", "/api/simulate/sql_injection"),
    ],
)
def test_unauthenticated_requests_return_401(method: str, path: str):
    """Verifica il comportamento atteso: unauthenticated requests return 401."""
    with TestClient(app) as client:
        assert getattr(client, method)(path).status_code == 401


def test_unauthorized_viewer_returns_403_and_ws_rejects_unauth():
    """Verifica il comportamento atteso: unauthorized viewer returns 403 and ws rejects unauth."""
    with TestClient(app) as client:
        admin_h = _login(client, ADMIN)
        client.post(
            "/api/users",
            json={"username": "audit_viewer", "password": "viewer-pass-123", "role": "viewer"},
            headers=admin_h,
        )
        viewer_h = _login(client, {"username": "audit_viewer", "password": "viewer-pass-123"})

        assert client.delete("/api/alerts", headers=viewer_h).status_code == 403
        assert client.patch("/api/detectors/port_scan", json={"enabled": False}, headers=viewer_h).status_code == 403
        assert client.post("/api/simulate/xss", headers=viewer_h).status_code == 403

        with client.websocket_connect("/ws/live") as ws:
            ws.send_json({"type": "auth", "token": "token-non-valido"})
            with pytest.raises(WebSocketDisconnect) as exc:
                ws.receive_json()
            assert exc.value.code == 4401


def test_no_raw_payload_stored_in_database():
    """Verifica il comportamento atteso: no raw payload stored in database."""
    init_db()
    with TestClient(app) as client:
        headers = _login(client, ADMIN)
        client.delete("/api/alerts", headers=headers)

        secret_marker = "RAW_PAYLOAD_SECRET_MARKER_98765"
        ev = NetworkEvent(
            timestamp=1700002000.0,
            src_ip="203.0.113.55",
            dst_ip="10.0.0.5",
            protocol="TCP",
            src_port=52000,
            dst_port=80,
            flags="PA",
            length=120,
            payload=f"GET /?q=<script>alert(1)</script>&note={secret_marker} HTTP/1.1",
        )
        engine.process_event(ev)

        assert not hasattr(AlertRecord, "payload")
        with SessionLocal() as session:
            records = session.scalars(select(AlertRecord)).all()
            assert len(records) >= 1
            for rec in records:
                assert secret_marker not in (rec.description or "")
                assert secret_marker not in str(rec.details or {})