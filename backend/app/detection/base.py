"""Interfaccia comune delle strategie di rilevamento (pattern Strategy)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional

from ..models import Detection, NetworkEvent


class DetectionStrategy(ABC):
    """Ogni algoritmo di rilevamento implementa `analyze` e può essere attivato,
    disattivato o riconfigurato a runtime senza toccare il motore."""

    name: str = ""
    label: str = ""
    description: str = ""
    default_params: dict[str, Any] = {}

    def __init__(self, **params: Any) -> None:
        """Funzione di supporto interna per init  ."""
        self.enabled = True
        self.params: dict[str, Any] = dict(self.default_params)
        if params:
            self.configure(**params)

    @abstractmethod
    def analyze(self, event: NetworkEvent) -> Optional[Detection]:
        """Esamina un evento e restituisce una Detection se rileva un comportamento sospetto."""

    def configure(self, **params: Any) -> None:
        """Implementa l'operazione configure del componente."""
        unknown = set(params) - set(self.default_params)
        if unknown:
            raise ValueError(f"Parametri sconosciuti: {', '.join(sorted(unknown))}")
        cleaned: dict[str, Any] = {}
        for key, value in params.items():
            default = self.default_params[key]
            try:
                if isinstance(default, list):
                    if isinstance(value, str):
                        value = [v.strip() for v in value.split(",") if v.strip()]
                    if not isinstance(value, list):
                        raise TypeError
                    elem_type = type(default[0]) if default else str
                    value = [elem_type(v) for v in value]
                elif isinstance(default, int):
                    value = int(value)
                    if value < 1:
                        raise ValueError
                elif isinstance(default, float):
                    value = float(value)
                    if value <= 0:
                        raise ValueError
            except (TypeError, ValueError):
                raise ValueError(f"Valore non valido per '{key}': {value!r}") from None
            cleaned[key] = value
        self.params.update(cleaned)

    def to_dict(self) -> dict[str, Any]:
        """Implementa l'operazione to dict del componente."""
        return {
            "name": self.name,
            "label": self.label,
            "description": self.description,
            "enabled": self.enabled,
            "params": self.params,
        }
