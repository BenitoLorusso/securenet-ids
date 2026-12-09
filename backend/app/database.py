"""Persistenza dello storico alert.

SQLite è la scelta di default: nessuna installazione, un solo file, più che sufficiente
per il volume di alert di un IDS (si salvano gli alert, non ogni pacchetto).
Per passare a PostgreSQL basta impostare SECURENET_DB_URL, ad esempio:
    postgresql+psycopg://user:pass@localhost/securenet
"""
from __future__ import annotations

import os

from sqlalchemy import JSON, Float, Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATABASE_URL = os.getenv("SECURENET_DB_URL", "sqlite:///./securenet.db")

_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
db_engine = create_engine(DATABASE_URL, connect_args=_connect_args)
SessionLocal = sessionmaker(bind=db_engine, expire_on_commit=False)


class Base(DeclarativeBase):
    """Classe base declarativa dei modelli SQLAlchemy."""
    pass


class AlertRecord(Base):
    """Modello ORM della tabella che conserva lo storico degli alert."""
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    rule: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[int] = mapped_column(Integer, index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(String(512))
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class UserRecord(Base):
    """Modello ORM dell'utente e dei dati necessari all'autenticazione."""
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16), default="viewer")
    created_at: Mapped[float] = mapped_column(Float)


def init_db() -> None:
    """Crea le tabelle mancanti e inizializza il database configurato."""
    Base.metadata.create_all(db_engine)
