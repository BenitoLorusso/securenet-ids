/**
 * Schermata dello storico degli alert con filtri e paginazione.
 */

import { useEffect, useState } from "react";
import { api } from "../api.js";
import AlertTable from "./AlertTable.jsx";
import { RULE_LABELS, SEVERITIES, SEVERITY_LABELS, fmtNumber } from "../format.js";

const PAGE_SIZE = 20;
const PERIODS = [
  ["", "Tutto lo storico"],
  ["3600", "Ultima ora"],
  ["86400", "Ultime 24 ore"],
  ["604800", "Ultimi 7 giorni"],
];

/** Mostra lo storico degli alert e consente di filtrare e scorrere i risultati. */
export default function History({ canClear = false }) {
  const [severity, setSeverity] = useState("");
  const [rule, setRule] = useState("");
  const [period, setPeriod] = useState("");
  const [ipInput, setIpInput] = useState("");
  const [ip, setIp] = useState("");
  const [page, setPage] = useState(0);
  const [tick, setTick] = useState(0);
  const [data, setData] = useState({ total: 0, items: [] });
  const [error, setError] = useState("");

  // Filtro IP con debounce: non interroga il server a ogni tasto.
  useEffect(() => {
    const timer = setTimeout(() => setIp(ipInput.trim()), 400);
    return () => clearTimeout(timer);
  }, [ipInput]);

  useEffect(() => setPage(0), [severity, rule, period, ip]);

  useEffect(() => {
    let cancelled = false;
    api
      .alerts({
        severity,
        rule,
        src_ip: ip,
        since: period ? Math.floor(Date.now() / 1000) - Number(period) : "",
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      })
      .then((r) => {
        if (!cancelled) {
          setData(r);
          setError("");
        }
      })
      .catch((e) => !cancelled && setError(e.message));
    return () => {
      cancelled = true;
    };
  }, [severity, rule, period, ip, page, tick]);

  const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
  const hasFilters = severity || rule || period || ip;

  const clearHistory = async () => {
    if (!window.confirm("Eliminare definitivamente tutto lo storico degli alert?")) return;
    try {
      await api.clearAlerts();
      setPage(0);
      setTick((t) => t + 1);
    } catch (e) {
      setError(e.message);
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Storico alert</h2>
        <span className="muted">{fmtNumber(data.total)} risultati</span>
      </div>

      <div className="filters">
        <label>
          Gravità
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Tutte</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {SEVERITY_LABELS[s]}
              </option>
            ))}
          </select>
        </label>
        <label>
          Regola
          <select value={rule} onChange={(e) => setRule(e.target.value)}>
            <option value="">Tutte</option>
            {Object.entries(RULE_LABELS).map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label>
          Periodo
          <select value={period} onChange={(e) => setPeriod(e.target.value)}>
            {PERIODS.map(([v, label]) => (
              <option key={v} value={v}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label>
          IP di origine
          <input
            value={ipInput}
            onChange={(e) => setIpInput(e.target.value)}
            placeholder="es. 203.0.113"
            className="mono"
          />
        </label>
        <div className="filters-actions">
          {hasFilters && (
            <button
              className="btn"
              onClick={() => {
                setSeverity("");
                setRule("");
                setPeriod("");
                setIpInput("");
              }}
            >
              Azzera filtri
            </button>
          )}
          <button className="btn" onClick={() => setTick((t) => t + 1)}>
            Aggiorna
          </button>
          {canClear && (
            <button className="btn danger" onClick={clearHistory}>
              Svuota storico
            </button>
          )}
        </div>
      </div>

      {error && <div className="error">Impossibile caricare lo storico: {error}</div>}

      <AlertTable
        alerts={data.items}
        empty={hasFilters ? "Nessun alert corrisponde ai filtri." : "Lo storico è vuoto: nessun alert registrato finora."}
      />

      <div className="pager">
        <button className="btn" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>
          Precedente
        </button>
        <span className="muted">
          Pagina {page + 1} di {pages}
        </span>
        <button className="btn" disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)}>
          Successiva
        </button>
      </div>
    </section>
  );
}
