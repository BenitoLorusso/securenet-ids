"""Autenticazione e autorizzazione.

- Password salvate con scrypt (libreria standard), mai in chiaro.
- Login restituisce un token JWT firmato (HS256) a scadenza.
- Il ruolo viene letto dal database a ogni richiesta: eliminare un utente o cambiarne
  il ruolo ha effetto subito, senza aspettare la scadenza del token.
- Ruoli: "admin" (può tutto) e "viewer" (sola lettura).
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from collections import deque
from typing import Any, Optional

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, select

from .database import SessionLocal, UserRecord

logger = logging.getLogger("securenet.auth")

ALGORITHM = "HS256"
ROLES = ("admin", "viewer")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LENGTH = 8
TOKEN_TTL_SECONDS = int(os.getenv("SECURENET_TOKEN_TTL_MINUTES", "480")) * 60

_env_secret = os.getenv("SECURENET_SECRET_KEY")
if not _env_secret:
    logger.warning(
        "SECURENET_SECRET_KEY non impostata: uso una chiave casuale valida solo per questa esecuzione "
        "(al riavvio tutte le sessioni decadono). Impostala per avere sessioni stabili."
    )
SECRET_KEY = _env_secret or secrets.token_urlsafe(48)


# --- password -------------------------------------------------------------------
def hash_password(password: str) -> str:
    """Calcola l'hash della password con salt e funzione di derivazione sicura."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Confronta una password in chiaro con l'hash memorizzato."""
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
        return hmac.compare_digest(digest, bytes.fromhex(digest_hex))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))  # per non rivelare se un utente esiste dai tempi di risposta


def validate_password(password: str) -> None:
    """Controlla che la password rispetti i requisiti minimi previsti."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"La password deve avere almeno {MIN_PASSWORD_LENGTH} caratteri")
    if len(password) > 128:
        raise ValueError("La password può avere al massimo 128 caratteri")


# --- utenti nel database -------------------------------------------------------------
def user_to_dict(user: UserRecord) -> dict[str, Any]:
    """Implementa l'operazione user to dict del componente."""
    return {"username": user.username, "role": user.role, "created_at": user.created_at}


def get_user(username: str) -> Optional[UserRecord]:
    """Implementa l'operazione get user del componente."""
    with SessionLocal() as session:
        return session.scalar(select(UserRecord).where(func.lower(UserRecord.username) == username.lower()))


def list_users() -> list[dict[str, Any]]:
    """Implementa l'operazione list users del componente."""
    with SessionLocal() as session:
        rows = session.scalars(select(UserRecord).order_by(UserRecord.username)).all()
        return [user_to_dict(u) for u in rows]


def create_user(username: str, password: str, role: str) -> dict[str, Any]:
    """Implementa l'operazione create user del componente."""
    if not USERNAME_RE.match(username):
        raise ValueError("Il nome utente deve avere 3-32 caratteri tra lettere, numeri, punto, trattino e underscore")
    if role not in ROLES:
        raise ValueError(f"Ruolo non valido: usa {' oppure '.join(ROLES)}")
    validate_password(password)
    if get_user(username):
        raise FileExistsError("Esiste già un utente con questo nome")
    with SessionLocal() as session:
        user = UserRecord(
            username=username, password_hash=hash_password(password), role=role, created_at=time.time()
        )
        session.add(user)
        session.commit()
        return user_to_dict(user)


def delete_user(username: str) -> bool:
    """Implementa l'operazione delete user del componente."""
    with SessionLocal() as session:
        user = session.scalar(select(UserRecord).where(func.lower(UserRecord.username) == username.lower()))
        if not user:
            return False
        session.delete(user)
        session.commit()
        return True


def set_password(username: str, new_password: str) -> None:
    """Implementa l'operazione set password del componente."""
    validate_password(new_password)
    with SessionLocal() as session:
        user = session.scalar(select(UserRecord).where(func.lower(UserRecord.username) == username.lower()))
        if not user:
            raise KeyError(username)
        user.password_hash = hash_password(new_password)
        session.commit()


def ensure_admin() -> None:
    """Al primo avvio crea l'amministratore. Se la password non è in SECURENET_ADMIN_PASSWORD
    ne genera una casuale e la scrive nel log una sola volta."""
    with SessionLocal() as session:
        if session.scalar(select(func.count(UserRecord.id))):
            return
    username = os.getenv("SECURENET_ADMIN_USER", "admin")
    password = os.getenv("SECURENET_ADMIN_PASSWORD")
    generated = not password
    if generated:
        password = secrets.token_urlsafe(12)
    create_user(username, password, "admin")
    if generated:
        logger.warning(
            "\n=====================================================\n"
            "  Primo avvio: creato l'utente amministratore\n"
            "  utente:   %s\n"
            "  password: %s\n"
            "  Cambiala dalla pagina Account dopo il primo accesso.\n"
            "=====================================================",
            username,
            password,
        )
    else:
        logger.info("Creato l'utente amministratore '%s'", username)


# --- token -------------------------------------------------------------------------
def create_token(username: str) -> tuple[str, int]:
    """Genera un token di autenticazione firmato con i dati dell'utente e la relativa scadenza."""
    now = int(time.time())
    payload = {"sub": username, "iat": now, "exp": now + TOKEN_TTL_SECONDS}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM), TOKEN_TTL_SECONDS


def user_from_token(token: Optional[str]) -> Optional[dict[str, Any]]:
    """Restituisce l'utente corrispondente al token, oppure None se non valido, scaduto o revocato."""
    if not token:
        return None
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
    except jwt.PyJWTError:
        return None
    user = get_user(str(payload["sub"]))
    return user_to_dict(user) if user else None


_bearer = HTTPBearer(auto_error=False)


def current_user(credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)) -> dict[str, Any]:
    """Implementa l'operazione current user del componente."""
    user = user_from_token(credentials.credentials if credentials else None)
    if user is None:
        raise HTTPException(401, "Accesso richiesto o sessione scaduta", headers={"WWW-Authenticate": "Bearer"})
    return user


def require_admin(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    """Verifica che l'utente autenticato disponga del ruolo amministrativo."""
    if user["role"] != "admin":
        raise HTTPException(403, "Operazione riservata agli amministratori")
    return user


# --- protezione dal brute force sul login ------------------------------------------------
class LoginThrottle:
    """Blocca temporaneamente chi sbaglia troppe volte, per singolo account e per indirizzo IP."""

    def __init__(self, per_account: int = 5, per_ip: int = 20, window: float = 300.0) -> None:
        """Funzione di supporto interna per init  ."""
        self.per_account = per_account
        self.per_ip = per_ip
        self.window = window
        self._fails: dict[str, deque[float]] = {}

    def _recent(self, key: str, now: float) -> deque[float]:
        """Funzione di supporto interna per recent."""
        q = self._fails.get(key)
        if q is None:
            return deque()
        while q and q[0] < now - self.window:
            q.popleft()
        if not q:
            del self._fails[key]
        return q

    def _keys(self, ip: str, username: str):
        """Funzione di supporto interna per keys."""
        return ((f"u:{ip}|{username.lower()}", self.per_account), (f"ip:{ip}", self.per_ip))

    def retry_after(self, ip: str, username: str) -> int:
        """Secondi da attendere prima di poter riprovare (0 se il login è permesso)."""
        now = time.time()
        for key, limit in self._keys(ip, username):
            q = self._recent(key, now)
            if len(q) >= limit:
                return int(q[0] + self.window - now) + 1
        return 0

    def failure(self, ip: str, username: str) -> None:
        """Implementa l'operazione failure del componente."""
        now = time.time()
        if len(self._fails) > 10000:
            for key in list(self._fails):
                self._recent(key, now)
        for key, _ in self._keys(ip, username):
            self._fails.setdefault(key, deque()).append(now)

    def success(self, ip: str, username: str) -> None:
        """Implementa l'operazione success del componente."""
        self._fails.pop(self._keys(ip, username)[0][0], None)

    def reset(self) -> None:
        """Implementa l'operazione reset del componente."""
        self._fails.clear()


throttle = LoginThrottle()
