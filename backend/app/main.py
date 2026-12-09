"""API REST + WebSocket di SecureNet."""
from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from . import auth, repository
from .alerts.observers import DatabaseObserver, LogObserver, WebSocketObserver
from .capture.simulator import SCENARIO_LABELS, TrafficSimulator
from .database import SessionLocal, init_db
from .pipeline import build_engine
from .ws import ConnectionManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

MODE = os.getenv("SECURENET_MODE", "simulator").lower()  # "simulator" | "live"
IFACE = os.getenv("SECURENET_IFACE") or None
BPF_FILTER = os.getenv("SECURENET_BPF") or None
WS_AUTH_TIMEOUT = 5.0  # secondi concessi al client per inviare il token dopo la connessione

manager = ConnectionManager()
# L'ordine conta: il DatabaseObserver assegna l'id prima che il WebSocket invii l'alert.
engine = build_engine([DatabaseObserver(SessionLocal), WebSocketObserver(manager), LogObserver()])

# Dipendenze di accesso: qualunque utente autenticato / solo amministratori.
authenticated = [Depends(auth.current_user)]
admin_only = [Depends(auth.require_admin)]


def create_source():
    """Seleziona la sorgente degli eventi in base alla modalità di esecuzione configurata."""
    if MODE == "live":
        from .capture.sniffer import ScapySniffer

        return ScapySniffer(engine.process_event, iface=IFACE, bpf_filter=BPF_FILTER)
    return TrafficSimulator(engine.process_event)


async def stats_loop() -> None:
    """Invia periodicamente ai client collegati le statistiche aggiornate del traffico."""
    while True:
        await asyncio.sleep(1)
        if manager.connections:
            await manager.broadcast({"type": "stats", "data": engine.snapshot()})


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Inizializza le risorse applicative all'avvio e ne gestisce la chiusura."""
    init_db()
    auth.ensure_admin()
    manager.bind_loop(asyncio.get_running_loop())
    source = create_source()
    source.start()
    app.state.source = source
    task = asyncio.create_task(stats_loop())
    yield
    task.cancel()
    source.stop()


app = FastAPI(title="SecureNet IDS", version="0.2.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- modelli di input ---------------------------------------------------------
class DetectorUpdate(BaseModel):
    """Raggruppa i dati e le operazioni relativi a DetectorUpdate."""
    enabled: Optional[bool] = None
    params: Optional[dict[str, Any]] = None


class LoginBody(BaseModel):
    """Raggruppa i dati e le operazioni relativi a LoginBody."""
    username: str
    password: str


class PasswordChange(BaseModel):
    """Raggruppa i dati e le operazioni relativi a PasswordChange."""
    current_password: str
    new_password: str


class NewUser(BaseModel):
    """Raggruppa i dati e le operazioni relativi a NewUser."""
    username: str
    password: str
    role: str = "viewer"


# --- autenticazione -----------------------------------------------------------
@app.get("/api/health")
def health():
    """Implementa l'operazione health del componente."""
    return {"status": "ok", "mode": MODE}


@app.post("/api/auth/login")
def login(body: LoginBody, request: Request):
    """Implementa l'operazione login del componente."""
    ip = request.client.host if request.client else "unknown"
    wait = auth.throttle.retry_after(ip, body.username)
    if wait:
        raise HTTPException(
            429, f"Troppi tentativi falliti. Riprova tra {wait} secondi.", headers={"Retry-After": str(wait)}
        )
    user = auth.get_user(body.username)
    # Si verifica sempre un hash, anche se l'utente non esiste, per non rivelarlo dai tempi di risposta.
    valid = auth.verify_password(body.password, user.password_hash if user else auth._DUMMY_HASH)
    if not user or not valid:
        auth.throttle.failure(ip, body.username)
        raise HTTPException(401, "Nome utente o password non corretti")
    auth.throttle.success(ip, body.username)
    token, expires_in = auth.create_token(user.username)
    return {"token": token, "expires_in": expires_in, "user": auth.user_to_dict(user)}


@app.get("/api/auth/me")
def me(user: dict = Depends(auth.current_user)):
    """Implementa l'operazione me del componente."""
    return user


@app.post("/api/auth/password")
def change_password(body: PasswordChange, user: dict = Depends(auth.current_user)):
    """Implementa l'operazione change password del componente."""
    record = auth.get_user(user["username"])
    if not record or not auth.verify_password(body.current_password, record.password_hash):
        raise HTTPException(403, "La password attuale non è corretta")
    try:
        auth.set_password(user["username"], body.new_password)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return {"status": "ok"}


# --- gestione utenti (solo admin) ---------------------------------------------------
@app.get("/api/users", dependencies=admin_only)
def users_list():
    """Implementa l'operazione users list del componente."""
    return auth.list_users()


@app.post("/api/users", status_code=201, dependencies=admin_only)
def users_create(body: NewUser):
    """Implementa l'operazione users create del componente."""
    try:
        return auth.create_user(body.username, body.password, body.role)
    except FileExistsError as exc:
        raise HTTPException(409, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.delete("/api/users/{username}", dependencies=admin_only)
def users_delete(username: str, admin: dict = Depends(auth.require_admin)):
    """Implementa l'operazione users delete del componente."""
    if username.lower() == admin["username"].lower():
        raise HTTPException(409, "Non puoi eliminare il tuo stesso account")
    if not auth.delete_user(username):
        raise HTTPException(404, f"Utente '{username}' non trovato")
    return {"deleted": username}


# --- dati -----------------------------------------------------------------------
@app.get("/api/capture", dependencies=authenticated)
def capture_info():
    """Implementa l'operazione capture info del componente."""
    source = app.state.source
    return {
        "mode": MODE,
        "running": source.is_alive(),
        "interface": IFACE,
        "scenarios": [{"name": k, "label": v} for k, v in SCENARIO_LABELS.items()] if MODE != "live" else [],
    }


@app.get("/api/alerts", dependencies=authenticated)
def list_alerts(
    severity: Optional[str] = Query(None, pattern="^(low|medium|high|critical)$"),
    rule: Optional[str] = None,
    src_ip: Optional[str] = None,
    since: Optional[float] = Query(None, description="Timestamp epoch (secondi)"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """Implementa l'operazione list alerts del componente."""
    with SessionLocal() as session:
        total, items = repository.query_alerts(
            session, severity=severity, rule=rule, src_ip=src_ip, since=since, limit=limit, offset=offset
        )
    return {"total": total, "items": items}


@app.delete("/api/alerts", dependencies=admin_only)
def clear_alerts():
    """Elimina i record di alert presenti nello storico."""
    with SessionLocal() as session:
        return {"deleted": repository.clear_alerts(session)}


@app.get("/api/stats", dependencies=authenticated)
def stats():
    """Implementa l'operazione stats del componente."""
    with SessionLocal() as session:
        return repository.summary(session)


@app.get("/api/stats/timeline", dependencies=authenticated)
def stats_timeline(range: str = Query("1h", pattern="^(1h|24h|7d)$")):
    """Implementa l'operazione stats timeline del componente."""
    with SessionLocal() as session:
        return repository.timeline(session, range)


@app.get("/api/detectors", dependencies=authenticated)
def list_detectors():
    """Implementa l'operazione list detectors del componente."""
    return [s.to_dict() for s in engine.strategies]


@app.patch("/api/detectors/{name}", dependencies=admin_only)
def update_detector(name: str, body: DetectorUpdate):
    """Implementa l'operazione update detector del componente."""
    try:
        strategy = engine.update_detector(name, body.enabled, body.params)
    except KeyError:
        raise HTTPException(404, f"Rilevatore '{name}' non trovato")
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return strategy.to_dict()


@app.post("/api/simulate/{scenario}", status_code=202, dependencies=admin_only)
def simulate(scenario: str):
    """Implementa l'operazione simulate del componente."""
    source = app.state.source
    if not isinstance(source, TrafficSimulator):
        raise HTTPException(409, "La simulazione è disponibile solo in modalità simulator")
    try:
        source.trigger(scenario)
    except KeyError:
        raise HTTPException(404, f"Scenario '{scenario}' non trovato")
    return {"scenario": scenario, "queued_at": time.time()}


@app.websocket("/ws/live")
async def ws_live(ws: WebSocket):
    """Il client si collega e, entro pochi secondi, invia {"type": "auth", "token": "..."}.
    Il token non passa dall'URL, così non finisce nei log dei server o dei proxy."""
    await ws.accept()
    user = None
    try:
        msg = await asyncio.wait_for(ws.receive_json(), timeout=WS_AUTH_TIMEOUT)
        if isinstance(msg, dict) and msg.get("type") == "auth":
            user = auth.user_from_token(msg.get("token"))
    except Exception:  # timeout, disconnessione o messaggio non valido
        user = None
    if user is None:
        await ws.close(code=4401)
        return

    manager.add(ws)
    try:
        await ws.send_json({"type": "ready", "user": user})
        await ws.send_json({"type": "stats", "data": engine.snapshot()})
        while True:
            await ws.receive_text()  # mantiene aperta la connessione
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(ws)
