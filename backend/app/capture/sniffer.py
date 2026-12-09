"""Cattura pacchetti reale con Scapy.

Richiede privilegi elevati (root su Linux/macOS, Npcap + amministratore su Windows).
Scapy viene importato solo qui, così il resto dell'app funziona anche senza.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

from ..models import NetworkEvent

logger = logging.getLogger("securenet.sniffer")


def packet_to_event(pkt) -> Optional[NetworkEvent]:
    """Converte un pacchetto Scapy in un NetworkEvent (None se non è IP)."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.packet import Raw

    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        return None

    protocol, sport, dport, flags = "OTHER", None, None, ""
    if TCP in pkt:
        protocol, sport, dport, flags = "TCP", pkt[TCP].sport, pkt[TCP].dport, str(pkt[TCP].flags)
    elif UDP in pkt:
        protocol, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
    elif ICMP in pkt:
        protocol = "ICMP"

    payload = ""
    if Raw in pkt:
        payload = bytes(pkt[Raw].load)[:512].decode("latin-1", errors="replace")

    return NetworkEvent(
        timestamp=time.time(),
        src_ip=src,
        dst_ip=dst,
        protocol=protocol,
        src_port=sport,
        dst_port=dport,
        flags=flags,
        length=len(pkt),
        payload=payload,
    )


class ScapySniffer(threading.Thread):
    """Esegue la cattura dei pacchetti di rete in un thread separato."""
    def __init__(
        self,
        on_event: Callable[[NetworkEvent], None],
        iface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
    ) -> None:
        """Funzione di supporto interna per init  ."""
        super().__init__(daemon=True, name="securenet-sniffer")
        self._on_event = on_event
        self._iface = iface
        self._bpf = bpf_filter
        self._stop_evt = threading.Event()

    def stop(self) -> None:
        """Implementa l'operazione stop del componente."""
        self._stop_evt.set()

    def _handle(self, pkt) -> None:
        """Funzione di supporto interna per handle."""
        event = packet_to_event(pkt)
        if event is not None:
            self._on_event(event)

    def run(self) -> None:
        """Implementa l'operazione run del componente."""
        from scapy.all import sniff

        logger.info("Cattura avviata (interfaccia=%s, filtro=%s)", self._iface or "default", self._bpf)
        while not self._stop_evt.is_set():
            try:
                # timeout breve: permette di controllare periodicamente il flag di stop
                sniff(iface=self._iface, filter=self._bpf, prn=self._handle, store=False, timeout=1)
            except PermissionError:
                logger.error("Permessi insufficienti per la cattura: avvia il backend con privilegi elevati.")
                return
            except Exception:
                logger.exception("Errore di cattura, nuovo tentativo tra 2s")
                self._stop_evt.wait(2)
