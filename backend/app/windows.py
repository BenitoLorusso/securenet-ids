"""Finestra scorrevole per chiave, usata da strategie e handler."""
from __future__ import annotations

from collections import deque
from typing import Any, Hashable


class KeyedWindow:
    """Per ogni chiave conserva gli elementi visti nell'ultima finestra di tempo."""

    def __init__(self, gc_every: int = 2000) -> None:
        """Funzione di supporto interna per init  ."""
        self._data: dict[Hashable, deque] = {}
        self._ops = 0
        self._gc_every = gc_every

    def add(self, key: Hashable, ts: float, value: Any = None, window: float = 10.0) -> deque:
        """Implementa l'operazione add del componente."""
        items = self._data.setdefault(key, deque())
        items.append((ts, value))
        cutoff = ts - window
        while items and items[0][0] < cutoff:
            items.popleft()
        self._ops += 1
        if self._ops % self._gc_every == 0:
            self._gc(cutoff)
        return items

    def reset(self, key: Hashable) -> None:
        """Implementa l'operazione reset del componente."""
        self._data.pop(key, None)

    def _gc(self, cutoff: float) -> None:
        """Funzione di supporto interna per gc."""
        stale = [k for k, items in self._data.items() if not items or items[-1][0] < cutoff]
        for key in stale:
            del self._data[key]
