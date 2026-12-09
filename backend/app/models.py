"""Modelli di dominio condivisi da tutto il backend."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any, Optional


class Severity(IntEnum):
    """Rappresenta i livelli di gravità utilizzati per classificare gli alert."""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        """Implementa l'operazione label del componente."""
        return self.name.lower()

    def escalate(self) -> "Severity":
        """Implementa l'operazione escalate del componente."""
        return Severity(min(int(self) + 1, int(Severity.CRITICAL)))


def iso(ts: float) -> str:
    """Implementa l'operazione iso del componente."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


@dataclass
class NetworkEvent:
    """Un pacchetto/flusso normalizzato, indipendente dalla sorgente (Scapy o simulatore)."""

    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str = "TCP"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    flags: str = ""
    length: int = 0
    payload: str = ""

    def to_dict(self, payload_limit: int = 80) -> dict[str, Any]:
        """Implementa l'operazione to dict del componente."""
        return {
            "ts": self.timestamp,
            "timestamp": iso(self.timestamp),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "flags": self.flags,
            "length": self.length,
            "payload": self.payload[:payload_limit],
        }


@dataclass
class Detection:
    """Risultato di una strategia di rilevamento, prima di diventare un Alert."""

    rule: str
    severity: Severity
    description: str
    src_ip: str
    dst_ip: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Alert:
    """Rappresenta un rilevamento convertito in segnalazione da gestire e distribuire."""
    rule: str
    severity: Severity
    description: str
    src_ip: str
    dst_ip: str
    timestamp: float
    details: dict[str, Any] = field(default_factory=dict)
    id: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        """Implementa l'operazione to dict del componente."""
        return {
            "id": self.id,
            "ts": self.timestamp,
            "timestamp": iso(self.timestamp),
            "rule": self.rule,
            "severity": self.severity.label,
            "severity_level": int(self.severity),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "description": self.description,
            "details": self.details,
        }
