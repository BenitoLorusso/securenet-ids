"""Benchmarking sperimentale (FR-08, NFR-01..NFR-03, NFR-07):
Esecuzione comparativa delle strategie su tracce PCAP a carico crescente, misurando
throughput, latenza p95, packet loss, CPU e RAM.
"""
from __future__ import annotations

import argparse
import csv
import math
import os
import random
import time
from pathlib import Path

from app.alerts.handlers import AlertHandler
from app.detection.base import DetectionStrategy
from app.detection.strategies import (
    BlacklistStrategy,
    BruteForceStrategy,
    PayloadSignatureStrategy,
    PortScanStrategy,
    SynFloodStrategy,
)
from app.engine import DetectionEngine
from app.models import Alert, NetworkEvent


class NullHandler(AlertHandler):
    """Consuma gli alert senza ulteriori elaborazioni durante le misure di benchmark."""
    def process(self, alert: Alert):
        """Implementa l'operazione process del componente."""
        return alert


def _get_process_metrics() -> tuple[float, float]:
    """Funzione di supporto interna per get process metrics."""
    try:
        import psutil  # type: ignore

        proc = psutil.Process(os.getpid())
        rss_mb = proc.memory_info().rss / (1024 * 1024)
        ct = proc.cpu_times()
        return rss_mb, ct.user + ct.system
    except ImportError:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF)
        rss_kb = usage.ru_maxrss / 1024 if os.uname().sysname == "Darwin" else usage.ru_maxrss
        return rss_kb / 1024.0, usage.ru_utime + usage.ru_stime


def _load_or_generate_events(pcap_path: str | None, count: int, seed: int = 42) -> list[NetworkEvent]:
    """Funzione di supporto interna per load or generate events."""
    if pcap_path and Path(pcap_path).exists():
        try:
            from scapy.all import rdpcap  # type: ignore
            from app.capture.sniffer import packet_to_event

            packets = rdpcap(pcap_path)
            events = [ev for pkt in packets if (ev := packet_to_event(pkt)) is not None]
            if events:
                out = []
                while len(out) < count:
                    out.extend(events[: count - len(out)])
                return out
        except Exception as exc:
            print(f"[AVVISO] Impossibile leggere PCAP '{pcap_path}' ({exc}), uso traccia sintetica.")

    rng = random.Random(seed)
    base_ts = time.time()
    events: list[NetworkEvent] = []
    for i in range(count):
        kind = i % 10
        if kind == 0:
            events.append(
                NetworkEvent(
                    timestamp=base_ts + i * 0.001,
                    src_ip="203.0.113.10",
                    dst_ip="10.0.0.5",
                    protocol="TCP",
                    src_port=45000 + (i % 1000),
                    dst_port=1 + (i % 900),
                    flags="S",
                    length=60,
                )
            )
        elif kind == 1:
            events.append(
                NetworkEvent(
                    timestamp=base_ts + i * 0.001,
                    src_ip="203.0.113.20",
                    dst_ip="10.0.0.5",
                    protocol="TCP",
                    src_port=46000,
                    dst_port=80,
                    flags="PA",
                    length=120,
                    payload="GET /login?user=admin' OR '1'='1 HTTP/1.1",
                )
            )
        else:
            events.append(
                NetworkEvent(
                    timestamp=base_ts + i * 0.001,
                    src_ip=f"192.168.1.{10 + (i % 30)}",
                    dst_ip="10.0.0.5",
                    protocol="TCP",
                    src_port=50000 + (i % 1000),
                    dst_port=80,
                    flags="A",
                    length=66,
                )
            )
    return events


def _percentile(values: list[float], p: float) -> float:
    """Funzione di supporto interna per percentile."""
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil(p * len(s)) - 1))
    return s[idx]


def run_benchmark(strategy_name: str, events: list[NetworkEvent], queue_capacity: int = 50000) -> dict:
    """Esegue le misure prestazionali e restituisce i risultati raccolti."""
    strategy_map: dict[str, DetectionStrategy] = {
        "port_scan": PortScanStrategy(),
        "syn_flood": SynFloodStrategy(),
        "brute_force": BruteForceStrategy(),
        "payload_signature": PayloadSignatureStrategy(),
        "blacklist": BlacklistStrategy(),
    }
    strategies = list(strategy_map.values()) if strategy_name == "all" else [strategy_map[strategy_name]]
    engine = DetectionEngine(strategies=strategies, chain=NullHandler())

    dropped = 0
    processed = 0
    latencies_ms: list[float] = []

    rss_before, cpu_before = _get_process_metrics()
    wall_start = time.perf_counter()

    for ev in events:
        if queue_capacity > 0 and (processed - dropped) >= queue_capacity:
            dropped += 1
            continue
        t0 = time.perf_counter()
        engine.process_event(ev)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        processed += 1

    wall_elapsed = max(1e-9, time.perf_counter() - wall_start)
    rss_after, cpu_after = _get_process_metrics()
    cpu_delta = max(0.0, cpu_after - cpu_before)
    cpu_pct = min(100.0 * (os.cpu_count() or 1), (cpu_delta / wall_elapsed) * 100.0)

    return {
        "strategy": strategy_name,
        "events": len(events),
        "throughput_eps": round(len(events) / wall_elapsed, 2),
        "p95_latency_ms": round(_percentile(latencies_ms, 0.95), 4),
        "packet_loss_pct": round((dropped / len(events)) * 100.0 if events else 0.0, 4),
        "cpu_pct": round(cpu_pct, 2),
        "ram_mb": round(max(rss_before, rss_after), 2),
    }


def main() -> None:
    """Punto di ingresso per l'esecuzione dello script o del benchmark."""
    parser = argparse.ArgumentParser(description="Benchmark comparativo strategie SecureNet")
    parser.add_argument("--pcap", type=str, default=None, help="Percorso a file .pcap/.pcapng")
    parser.add_argument("--loads", type=int, nargs="+", default=[500, 2500, 10000], help="Carichi crescenti")
    parser.add_argument(
        "--strategies",
        type=str,
        nargs="+",
        default=["port_scan", "syn_flood", "brute_force", "payload_signature", "blacklist", "all"],
    )
    parser.add_argument("--csv", type=str, default="benchmark_results.csv", help="File CSV di output")
    args = parser.parse_args()

    rows = []
    for load in args.loads:
        events = _load_or_generate_events(args.pcap, load)
        for strat in args.strategies:
            row = run_benchmark(strat, events)
            rows.append(row)
            print(
                f"Load={load:<6} | Strategy={strat:<18} | "
                f"Throughput={row['throughput_eps']:>9} ev/s | "
                f"p95={row['p95_latency_ms']:>7} ms | "
                f"Loss={row['packet_loss_pct']:>6}% | "
                f"CPU={row['cpu_pct']:>6}% | RAM={row['ram_mb']:>7} MB"
            )

    if args.csv and rows:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        print(f"Risultati salvati in {args.csv}")


if __name__ == "__main__":
    main()