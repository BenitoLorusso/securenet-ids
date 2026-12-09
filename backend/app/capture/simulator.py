"""Generatore di traffico sintetico con attacchi simulati.

Serve per sviluppare e dimostrare SecureNet senza privilegi di root né una rete reale.
Gli indirizzi degli attaccanti sono negli intervalli riservati alla documentazione (RFC 5737).
"""
from __future__ import annotations

import queue
import random
import threading
import time
from typing import Callable, Iterator

from ..models import NetworkEvent

WEB = "10.0.0.5"
SSH = "10.0.0.22"
CLIENTS = [f"192.168.1.{i}" for i in range(10, 40)]
SERVICES = [(WEB, 80, "TCP"), (WEB, 443, "TCP"), ("10.0.0.8", 53, "UDP"), ("10.0.0.12", 3306, "TCP")]
BLACKLISTED = "198.51.100.66"


def _attacker(rng: random.Random) -> str:
    """Funzione di supporto interna per attacker."""
    return f"203.0.113.{rng.randint(2, 250)}"


def _ev(src: str, dst: str, dport: int, flags: str = "S", payload: str = "", proto: str = "TCP", rng=random) -> NetworkEvent:
    """Funzione di supporto interna per ev."""
    return NetworkEvent(
        timestamp=time.time(),
        src_ip=src,
        dst_ip=dst,
        protocol=proto,
        src_port=rng.randint(40000, 65000),
        dst_port=dport,
        flags=flags if proto == "TCP" else "",
        length=len(payload) + 60,
        payload=payload,
    )


Scenario = Callable[[random.Random], Iterator[tuple[NetworkEvent, float]]]


def _port_scan(rng: random.Random):
    """Funzione di supporto interna per port scan."""
    attacker = _attacker(rng)
    for port in rng.sample(range(1, 1025), 25):
        yield _ev(attacker, WEB, port, rng=rng), 0.05


def _syn_flood(rng: random.Random):
    """Funzione di supporto interna per syn flood."""
    attacker = _attacker(rng)
    for _ in range(130):
        yield _ev(attacker, WEB, 80, rng=rng), 0.004


def _brute_force(rng: random.Random):
    """Funzione di supporto interna per brute force."""
    attacker = _attacker(rng)
    for _ in range(14):
        yield _ev(attacker, SSH, 22, rng=rng), 0.2


def _sql_injection(rng: random.Random):
    """Funzione di supporto interna per sql injection."""
    payload = "GET /login?user=admin%27%20OR%20%271%27%3D%271&pass=x HTTP/1.1\r\nHost: shop.local"
    yield _ev(_attacker(rng), WEB, 80, "PA", payload, rng=rng), 0.0


def _xss(rng: random.Random):
    """Funzione di supporto interna per xss."""
    payload = "GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1\r\nHost: shop.local"
    yield _ev(_attacker(rng), WEB, 80, "PA", payload, rng=rng), 0.0


def _blacklisted(rng: random.Random):
    """Funzione di supporto interna per blacklisted."""
    yield _ev(BLACKLISTED, WEB, 443, "S", rng=rng), 0.0


SCENARIOS: dict[str, Scenario] = {
    "port_scan": _port_scan,
    "syn_flood": _syn_flood,
    "brute_force": _brute_force,
    "sql_injection": _sql_injection,
    "xss": _xss,
    "blacklisted_ip": _blacklisted,
}

SCENARIO_LABELS = {
    "port_scan": "Port scan",
    "syn_flood": "SYN flood",
    "brute_force": "Brute force SSH",
    "sql_injection": "SQL injection",
    "xss": "XSS",
    "blacklisted_ip": "IP in blacklist",
}


class TrafficSimulator(threading.Thread):
    """Genera eventi di rete sintetici e scenari di attacco in un thread dedicato."""
    def __init__(
        self,
        on_event: Callable[[NetworkEvent], None],
        rate: float = 12.0,
        attack_interval: tuple[float, float] = (25.0, 50.0),
    ) -> None:
        """Funzione di supporto interna per init  ."""
        super().__init__(daemon=True, name="securenet-simulator")
        self._on_event = on_event
        self._rate = rate
        self._interval = attack_interval
        self._rng = random.Random()
        self._queue: queue.Queue[str] = queue.Queue()
        self._stop_evt = threading.Event()
        self._next_attack = time.time() + 8  # il primo attacco arriva presto, per la demo

    def trigger(self, scenario: str) -> None:
        """Implementa l'operazione trigger del componente."""
        if scenario not in SCENARIOS:
            raise KeyError(scenario)
        self._queue.put(scenario)

    def stop(self) -> None:
        """Implementa l'operazione stop del componente."""
        self._stop_evt.set()

    def run(self) -> None:
        """Implementa l'operazione run del componente."""
        while not self._stop_evt.is_set():
            scenario = None
            try:
                scenario = self._queue.get_nowait()
            except queue.Empty:
                if time.time() >= self._next_attack:
                    scenario = self._rng.choice(list(SCENARIOS))
                    self._next_attack = time.time() + self._rng.uniform(*self._interval)
            if scenario:
                self._run_scenario(scenario)
            else:
                self._on_event(self._normal_event())
                self._stop_evt.wait(self._rng.expovariate(self._rate))

    def _run_scenario(self, name: str) -> None:
        """Funzione di supporto interna per run scenario."""
        for event, delay in SCENARIOS[name](self._rng):
            if self._stop_evt.is_set():
                return
            self._on_event(event)
            if delay:
                self._stop_evt.wait(delay)

    def _normal_event(self) -> NetworkEvent:
        """Funzione di supporto interna per normal event."""
        rng = self._rng
        dst, port, proto = rng.choice(SERVICES)
        flags = rng.choices(["A", "PA", "FA", "S"], weights=[50, 35, 10, 5])[0]
        payload = "GET /index.html HTTP/1.1\r\nHost: shop.local" if port == 80 and flags == "PA" else ""
        return _ev(rng.choice(CLIENTS), dst, port, flags, payload, proto, rng)
