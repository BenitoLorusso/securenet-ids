"""Strategie concrete di rilevamento."""
from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import unquote_plus

from ..models import Detection, NetworkEvent, Severity
from ..windows import KeyedWindow
from .base import DetectionStrategy


class PortScanStrategy(DetectionStrategy):
    """Raggruppa i dati e le operazioni relativi a PortScanStrategy."""
    name = "port_scan"
    label = "Port scan"
    description = "Un host contatta molte porte diverse dello stesso bersaglio in poco tempo."
    default_params = {"threshold": 15, "window_seconds": 10}

    def __init__(self, **params: Any) -> None:
        """Funzione di supporto interna per init  ."""
        super().__init__(**params)
        self._windows = KeyedWindow()

    def analyze(self, event: NetworkEvent) -> Optional[Detection]:
        """Implementa l'operazione analyze del componente."""
        if event.dst_port is None or event.protocol not in ("TCP", "UDP"):
            return None
        key = (event.src_ip, event.dst_ip)
        window = self.params["window_seconds"]
        items = self._windows.add(key, event.timestamp, event.dst_port, window)
        ports = {port for _, port in items}
        if len(ports) < self.params["threshold"]:
            return None
        self._windows.reset(key)
        return Detection(
            rule=self.name,
            severity=Severity.MEDIUM,
            description=f"{event.src_ip} ha contattato {len(ports)} porte di {event.dst_ip} in {window}s",
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            details={"distinct_ports": len(ports), "sample_ports": sorted(ports)[:12], "window_seconds": window},
        )


class SynFloodStrategy(DetectionStrategy):
    """Raggruppa i dati e le operazioni relativi a SynFloodStrategy."""
    name = "syn_flood"
    label = "SYN flood"
    description = "Raffica di pacchetti SYN verso lo stesso bersaglio, tipica di un attacco DoS."
    default_params = {"threshold": 100, "window_seconds": 5}

    def __init__(self, **params: Any) -> None:
        """Funzione di supporto interna per init  ."""
        super().__init__(**params)
        self._windows = KeyedWindow()

    def analyze(self, event: NetworkEvent) -> Optional[Detection]:
        """Implementa l'operazione analyze del componente."""
        if event.protocol != "TCP" or event.flags != "S":
            return None
        key = (event.src_ip, event.dst_ip)
        window = self.params["window_seconds"]
        items = self._windows.add(key, event.timestamp, None, window)
        if len(items) < self.params["threshold"]:
            return None
        count = len(items)
        self._windows.reset(key)
        return Detection(
            rule=self.name,
            severity=Severity.HIGH,
            description=f"{count} pacchetti SYN da {event.src_ip} verso {event.dst_ip} in {window}s",
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            details={"syn_count": count, "window_seconds": window, "dst_port": event.dst_port},
        )


class BruteForceStrategy(DetectionStrategy):
    """Raggruppa i dati e le operazioni relativi a BruteForceStrategy."""
    name = "brute_force"
    label = "Brute force"
    description = "Troppi tentativi di connessione a un servizio di autenticazione (SSH, FTP, RDP...)."
    default_params = {"threshold": 10, "window_seconds": 30, "auth_ports": [22, 21, 23, 3389]}

    def __init__(self, **params: Any) -> None:
        """Funzione di supporto interna per init  ."""
        super().__init__(**params)
        self._windows = KeyedWindow()

    def analyze(self, event: NetworkEvent) -> Optional[Detection]:
        """Implementa l'operazione analyze del componente."""
        if event.protocol != "TCP" or event.flags != "S":
            return None
        if event.dst_port not in self.params["auth_ports"]:
            return None
        key = (event.src_ip, event.dst_ip, event.dst_port)
        window = self.params["window_seconds"]
        items = self._windows.add(key, event.timestamp, None, window)
        if len(items) < self.params["threshold"]:
            return None
        count = len(items)
        self._windows.reset(key)
        return Detection(
            rule=self.name,
            severity=Severity.HIGH,
            description=f"{count} tentativi di accesso da {event.src_ip} sulla porta {event.dst_port} di {event.dst_ip}",
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            details={"attempts": count, "dst_port": event.dst_port, "window_seconds": window},
        )


_SIGNATURES: dict[str, tuple[re.Pattern[str], Severity]] = {
    "sql_injection": (
        re.compile(r"(union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1|;\s*drop\s+table|information_schema)", re.I),
        Severity.HIGH,
    ),
    "xss": (re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.I), Severity.MEDIUM),
    "path_traversal": (re.compile(r"(\.\./){2,}|\.\.\\\.\.\\", re.I), Severity.MEDIUM),
    "command_injection": (
        re.compile(r"((;|\|\||&&)\s*(cat|ls|wget|curl|nc|bash|sh)\b|/bin/(ba)?sh)", re.I),
        Severity.CRITICAL,
    ),
}


class PayloadSignatureStrategy(DetectionStrategy):
    """Raggruppa i dati e le operazioni relativi a PayloadSignatureStrategy."""
    name = "payload_signature"
    label = "Firme nel payload"
    description = "Cerca nel contenuto dei pacchetti firme note di SQL injection, XSS, path traversal e command injection."
    default_params = {"signatures": list(_SIGNATURES)}

    def configure(self, **params: Any) -> None:
        """Implementa l'operazione configure del componente."""
        super().configure(**params)
        unknown = set(self.params["signatures"]) - set(_SIGNATURES)
        if unknown:
            raise ValueError(f"Firme sconosciute: {', '.join(sorted(unknown))}")

    def analyze(self, event: NetworkEvent) -> Optional[Detection]:
        """Implementa l'operazione analyze del componente."""
        if not event.payload:
            return None
        text = unquote_plus(event.payload)
        for sig_name in self.params["signatures"]:
            pattern, severity = _SIGNATURES[sig_name]
            match = pattern.search(text)
            if match:
                return Detection(
                    rule=self.name,
                    severity=severity,
                    description=f"Firma {sig_name} da {event.src_ip} verso {event.dst_ip}",
                    src_ip=event.src_ip,
                    dst_ip=event.dst_ip,
                    details={"signature": sig_name, "match": match.group(0)[:80], "dst_port": event.dst_port},
                )
        return None


class BlacklistStrategy(DetectionStrategy):
    """Raggruppa i dati e le operazioni relativi a BlacklistStrategy."""
    name = "blacklist"
    label = "IP in blacklist"
    description = "Traffico proveniente da indirizzi presenti in una lista di IP malevoli."
    default_params = {"ips": ["198.51.100.66"]}

    def analyze(self, event: NetworkEvent) -> Optional[Detection]:
        """Implementa l'operazione analyze del componente."""
        if event.src_ip not in self.params["ips"]:
            return None
        return Detection(
            rule=self.name,
            severity=Severity.HIGH,
            description=f"Traffico da un IP in blacklist: {event.src_ip}",
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            details={"dst_port": event.dst_port, "protocol": event.protocol},
        )
