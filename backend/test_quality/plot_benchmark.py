"""Genera solo immagini PNG ad alta risoluzione (300 DPI) a partire da risultati_bench.csv
per l'inserimento nel report di collaudo.
"""
from __future__ import annotations

import csv
from pathlib import Path
import matplotlib.pyplot as plt

LABELS = {
    "port_scan": "Port Scan",
    "syn_flood": "SYN Flood",
    "brute_force": "Brute Force",
    "payload_signature": "Payload Signature",
    "blacklist": "Blacklist",
    "all": "All (Pipeline completa)",
}

COLORS = {
    "port_scan": "#2b6cb0",
    "syn_flood": "#2f855a",
    "brute_force": "#d69e2e",
    "payload_signature": "#805ad5",
    "blacklist": "#319795",
    "all": "#c53030",
}


def load_rows(csv_path: str = "risultati_bench.csv") -> list[dict]:
    """Implementa l'operazione load rows del componente."""
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"File '{csv_path}' non trovato nella cartella corrente.")
    with path.open("r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = []
        for r in reader:
            rows.append(
                {
                    "strategy": r["strategy"],
                    "events": int(r["events"]),
                    "throughput_eps": float(r["throughput_eps"]),
                    "p95_latency_ms": float(r["p95_latency_ms"]),
                    "packet_loss_pct": float(r["packet_loss_pct"]),
                    "cpu_pct": float(r["cpu_pct"]),
                    "ram_mb": float(r["ram_mb"]),
                }
            )
        return rows


def plot_throughput_bar(rows: list[dict], target_load: int = 10000, out_prefix: str = "grafico_throughput") -> None:
    """Genera il grafico comparativo del throughput misurato."""
    subset = [r for r in rows if r["events"] == target_load]
    subset.sort(key=lambda x: x["throughput_eps"])

    names = [LABELS.get(r["strategy"], r["strategy"]) for r in subset]
    values = [r["throughput_eps"] for r in subset]
    bar_colors = [COLORS.get(r["strategy"], "#4a5568") for r in subset]

    fig, ax = plt.subplots(figsize=(8.5, 4.5), dpi=300)
    bars = ax.barh(names, values, color=bar_colors, height=0.58, edgecolor="none")

    ax.set_xlabel("Throughput (eventi / secondo)", fontsize=10, fontweight="bold")
    ax.set_title(
        f"Confronto Throughput per Strategia (Carico = {target_load:,} eventi)".replace(",", "."),
        fontsize=11,
        fontweight="bold",
        pad=12,
    )
    ax.grid(axis="x", linestyle="--", alpha=0.45)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_xlim(0, max(values) * 1.18)

    for bar, val in zip(bars, values):
        ax.text(
            val + max(values) * 0.015,
            bar.get_y() + bar.get_height() / 2,
            f"{val:,.0f} ev/s".replace(",", "."),
            va="center",
            ha="left",
            fontsize=8.5,
            color="#1a202c",
        )

    plt.tight_layout()
    fig.savefig(f"{out_prefix}_{target_load}.png", dpi=300)
    plt.close(fig)


def plot_scalability_curves(rows: list[dict], out_prefix: str = "grafico_scalabilita") -> None:
    """Genera i grafici che mostrano l'andamento delle metriche al variare del carico."""
    loads = sorted({r["events"] for r in rows})
    strategies = ["syn_flood", "brute_force", "payload_signature", "blacklist", "port_scan", "all"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.3), dpi=300)

    for strat in strategies:
        s_rows = sorted([r for r in rows if r["strategy"] == strat], key=lambda x: x["events"])
        if not s_rows:
            continue
        xs = [r["events"] for r in s_rows]
        ys_thr = [r["throughput_eps"] / 1000.0 for r in s_rows]
        ys_lat = [r["p95_latency_ms"] for r in s_rows]

        label = LABELS.get(strat, strat)
        color = COLORS.get(strat, "#4a5568")
        lw = 2.4 if strat == "all" else 1.6
        ls = "--" if strat == "all" else "-"

        ax1.plot(xs, ys_thr, marker="o", label=label, color=color, linewidth=lw, linestyle=ls)
        ax2.plot(xs, ys_lat, marker="s", label=label, color=color, linewidth=lw, linestyle=ls)

    ax1.set_title("Throughput al crescere del carico", fontsize=10.5, fontweight="bold")
    ax1.set_xlabel("Numero di eventi (carico)", fontsize=9.5)
    ax1.set_ylabel("Throughput (k eventi/s)", fontsize=9.5)
    ax1.set_xticks(loads)
    ax1.grid(True, linestyle="--", alpha=0.45)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    ax2.set_title("Latenza p95 al crescere del carico", fontsize=10.5, fontweight="bold")
    ax2.set_xlabel("Numero di eventi (carico)", fontsize=9.5)
    ax2.set_ylabel("Latenza p95 (ms)", fontsize=9.5)
    ax2.set_xticks(loads)
    ax2.grid(True, linestyle="--", alpha=0.45)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.5, 1.05), ncol=3, frameon=False, fontsize=8.5)

    plt.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(f"{out_prefix}.png", dpi=300)
    plt.close(fig)


if __name__ == "__main__":
    data = load_rows("risultati_bench.csv")
    plot_throughput_bar(data, target_load=10000)
    plot_scalability_curves(data)
    print("Immagini generate: grafico_throughput_10000.png e grafico_scalabilita.png")