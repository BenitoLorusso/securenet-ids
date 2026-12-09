"""Test delle credenziali, dei token, dei ruoli e degli endpoint protetti."""
import time

import jwt
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import auth

ADMIN = {"username": "admin", "password": "password-di-test-1"}


@pytest.fixture
def client():
    """Implementa l'operazione client del componente."""
    from app.main import app

    with TestClient(app) as c:
        yield c


def bearer(client, creds=ADMIN):
    """Implementa l'operazione bearer del componente."""
    r = client.post("/api/auth/login", json=creds)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def make_viewer(client, name, password="viewer-pass-1"):
    """Implementa l'operazione make viewer del componente."""
    r = client.post("/api/users", json={"username": name, "password": password, "role": "viewer"}, headers=bearer(client))
    assert r.status_code == 201, r.text
    return {"username": name, "password": password}


# --- password ---------------------------------------------------------------
def test_password_hash_roundtrip():
    """Verifica il comportamento atteso: password hash roundtrip."""
    stored = auth.hash_password("segreta-123")
    assert "segreta-123" not in stored
    assert auth.verify_password("segreta-123", stored)
    assert not auth.verify_password("sbagliata", stored)
    assert auth.hash_password("segreta-123") != stored  # salt diverso a ogni hash


# --- accesso agli endpoint ---------------------------------------------------
@pytest.mark.parametrize(
    "method,path",
    [
        ("get", "/api/alerts"),
        ("get", "/api/stats"),
        ("get", "/api/stats/timeline"),
        ("get", "/api/detectors"),
        ("get", "/api/capture"),
        ("get", "/api/users"),
        ("get", "/api/auth/me"),
        ("delete", "/api/alerts"),
        ("post", "/api/simulate/xss"),
    ],
)
def test_endpoints_require_login(client, method, path):
    """Verifica il comportamento atteso: endpoints require login."""
    assert getattr(client, method)(path).status_code == 401


def test_health_is_public(client):
    """Verifica il comportamento atteso: health is public."""
    assert client.get("/api/health").status_code == 200


def test_login_wrong_password_and_unknown_user_look_the_same(client):
    """Verifica il comportamento atteso: login wrong password and unknown user look the same."""
    a = client.post("/api/auth/login", json={"username": "admin", "password": "sbagliata"})
    b = client.post("/api/auth/login", json={"username": "nessuno", "password": "sbagliata"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_login_ok_and_me(client):
    """Verifica il comportamento atteso: login ok and me."""
    h = bearer(client)
    me = client.get("/api/auth/me", headers=h).json()
    assert me["username"] == "admin" and me["role"] == "admin"


def test_garbage_and_expired_tokens_rejected(client):
    """Verifica il comportamento atteso: garbage and expired tokens rejected."""
    assert client.get("/api/alerts", headers={"Authorization": "Bearer abc.def.ghi"}).status_code == 401
    expired = jwt.encode({"sub": "admin", "exp": int(time.time()) - 10}, auth.SECRET_KEY, algorithm="HS256")
    assert client.get("/api/alerts", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
    forged = jwt.encode({"sub": "admin", "exp": int(time.time()) + 600}, "un-altra-chiave-" + "y" * 40, algorithm="HS256")
    assert client.get("/api/alerts", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


# --- ruoli ------------------------------------------------------------------
def test_viewer_can_read_but_not_change(client):
    """Verifica il comportamento atteso: viewer can read but not change."""
    creds = make_viewer(client, "lettore1")
    h = bearer(client, creds)
    assert client.get("/api/alerts", headers=h).status_code == 200
    assert client.get("/api/detectors", headers=h).status_code == 200
    assert client.delete("/api/alerts", headers=h).status_code == 403
    assert client.patch("/api/detectors/blacklist", json={"enabled": False}, headers=h).status_code == 403
    assert client.post("/api/simulate/xss", headers=h).status_code == 403
    assert client.get("/api/users", headers=h).status_code == 403
    assert client.post("/api/users", json={"username": "x" * 5, "password": "abcdefgh1"}, headers=h).status_code == 403


def test_user_management_validation(client):
    """Verifica il comportamento atteso: user management validation."""
    h = bearer(client)
    assert client.post("/api/users", json={"username": "ab", "password": "abcdefgh1"}, headers=h).status_code == 422
    assert client.post("/api/users", json={"username": "valido", "password": "corta"}, headers=h).status_code == 422
    assert client.post("/api/users", json={"username": "valido", "password": "abcdefgh1", "role": "dio"}, headers=h).status_code == 422
    make_viewer(client, "duplicato")
    dup = client.post("/api/users", json={"username": "DUPLICATO", "password": "abcdefgh1"}, headers=h)
    assert dup.status_code == 409


def test_admin_cannot_delete_self(client):
    """Verifica il comportamento atteso: admin cannot delete self."""
    h = bearer(client)
    assert client.delete("/api/users/admin", headers=h).status_code == 409
    assert client.delete("/api/users/inesistente", headers=h).status_code == 404


def test_deleted_user_loses_access_immediately(client):
    """Verifica il comportamento atteso: deleted user loses access immediately."""
    creds = make_viewer(client, "temporaneo")
    h = bearer(client, creds)
    assert client.get("/api/alerts", headers=h).status_code == 200
    assert client.delete("/api/users/temporaneo", headers=bearer(client)).status_code == 200
    assert client.get("/api/alerts", headers=h).status_code == 401


# --- cambio password -------------------------------------------------------------
def test_change_password(client):
    """Verifica il comportamento atteso: change password."""
    creds = make_viewer(client, "cambiapw", "vecchia-pass-1")
    h = bearer(client, creds)
    wrong = client.post("/api/auth/password", json={"current_password": "no", "new_password": "nuova-pass-12"}, headers=h)
    assert wrong.status_code == 403
    short = client.post("/api/auth/password", json={"current_password": "vecchia-pass-1", "new_password": "corta"}, headers=h)
    assert short.status_code == 422
    ok = client.post("/api/auth/password", json={"current_password": "vecchia-pass-1", "new_password": "nuova-pass-12"}, headers=h)
    assert ok.status_code == 200
    assert client.post("/api/auth/login", json={"username": "cambiapw", "password": "vecchia-pass-1"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "cambiapw", "password": "nuova-pass-12"}).status_code == 200


# --- blocco dopo troppi tentativi -----------------------------------------------------
def test_login_throttled_after_repeated_failures(client):
    """Verifica il comportamento atteso: login throttled after repeated failures."""
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "admin", "password": "no"}).status_code == 401
    blocked = client.post("/api/auth/login", json=ADMIN)  # anche la password giusta viene rifiutata
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_successful_login_resets_failure_count(client):
    """Verifica il comportamento atteso: successful login resets failure count."""
    for _ in range(4):
        client.post("/api/auth/login", json={"username": "admin", "password": "no"})
    assert client.post("/api/auth/login", json=ADMIN).status_code == 200
    for _ in range(4):
        assert client.post("/api/auth/login", json={"username": "admin", "password": "no"}).status_code == 401


# --- WebSocket ------------------------------------------------------------------
def test_websocket_rejects_missing_or_bad_token(client):
    """Verifica il comportamento atteso: websocket rejects missing or bad token."""
    with client.websocket_connect("/ws/live") as ws:
        ws.send_json({"type": "auth", "token": "falso"})
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401


def test_websocket_rejects_wrong_first_message(client):
    """Verifica il comportamento atteso: websocket rejects wrong first message."""
    with client.websocket_connect("/ws/live") as ws:
        ws.send_json({"type": "hello"})
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401


def test_websocket_accepts_valid_token(client):
    """Verifica il comportamento atteso: websocket accepts valid token."""
    token = bearer(client)["Authorization"].split()[1]
    with client.websocket_connect("/ws/live") as ws:
        ws.send_json({"type": "auth", "token": token})
        ready = ws.receive_json()
        assert ready["type"] == "ready" and ready["user"]["username"] == "admin"
