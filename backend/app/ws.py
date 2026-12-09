"""Gestione dei client WebSocket e broadcast da thread esterni (sniffer/simulatore)."""
from __future__ import annotations

import asyncio
from typing import Any, Optional

from fastapi import WebSocket


class ConnectionManager:
    """Tiene solo le connessioni già autenticate: chi non ha ancora inviato un token valido non riceve nulla."""

    def __init__(self) -> None:
        """Funzione di supporto interna per init  ."""
        self.connections: set[WebSocket] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Implementa l'operazione bind loop del componente."""
        self._loop = loop

    def add(self, ws: WebSocket) -> None:
        """Implementa l'operazione add del componente."""
        self.connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        """Implementa l'operazione disconnect del componente."""
        self.connections.discard(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        """Operazione asincrona dell'applicazione: broadcast."""
        dead = []
        for ws in list(self.connections):
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

    def broadcast_threadsafe(self, message: dict[str, Any]) -> None:
        """Chiamabile da qualunque thread senza bloccarlo."""
        if self._loop and self._loop.is_running() and self.connections:
            asyncio.run_coroutine_threadsafe(self.broadcast(message), self._loop)
