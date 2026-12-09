/**
 * Dashboard riepilogativa con statistiche, andamento degli alert, eventi recenti e traffico.
 */

import { useEffect, useMemo, useState } from "react";
import { api } from "../api.js";
import TimelineChart from "./TimelineChart.jsx";
import SeverityBadge from "./SeverityBadge.jsx";
import { fmtNumber, fmtTime, fmtUptime, ruleLabel } from "../format.js";

const RANGES = [
  ["1h", "Ultima ora"],
  ["24h", "24 ore"],
  ["7d", "7 giorni"],
];

function Stat({ label, value, hint }) {
  return (
    <div className="stat">
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

function BarList({ items, empty }) {
  if (!items.length) return <div className="empty">{empty}</div>;
  const max = Math.max(...items.map((i) => i.count));
  return (
    <ul className="barlist">
      {items.map((item) => (
        <li key={item.key}>
          <span className={item.mono ? "mono" : ""}>{item.label}</span>
          <span className="barlist-track">
            <span style={{ width: `${(item.count / max) * 100}%` }} />
          </span>
          <span className="mono">{item.count}</span>
        </li>
      ))}
    </ul>
  );
}

/** Raccoglie indicatori, grafici e liste per monitorare in tempo reale l’attività rilevata. */
export default function Dashboard({ live }) {
  const { alerts, stats } = live;
  const [summary, setSummary] = useState(null);
  const [timeline, setTimeline] = useState(null);
  const [initial, setInitial] = useState([]);
  const [range, setRange] = useState("1h");
  const latestId = alerts[0]?.id;

  // Alert già presenti nello storico, per non partire da una schermata vuota.
  useEffect(() => {
    api.alerts({ limit: 12 }).then((r) => setInitial(r.items)).catch(() => {});
  }, []);

  // Aggiorna riepilogo e grafico quando arriva un nuovo alert (con piccolo debounce).
  useEffect(() => {
    const timer = setTimeout(() => {
      api.summary().then(setSummary).catch(() => {});
      api.timeline(range).then(setTimeline).catch(() => {});
    }, 300);
    return () => clearTimeout(timer);
  }, [latestId, range]);

  const feed = useMemo(() => {
    const seen = new Set();
    return [...alerts, ...initial].filter((a) => !seen.has(a.id) && seen.add(a.id)).slice(0, 12);
  }, [alerts, initial]);

  const bySeverity = summary?.by_severity ?? {};
  const ruleItems = Object.entries(summary?.by_rule ?? {}).map(([rule, count]) => ({
    key: rule,
    label: ruleLabel(rule),
    count,
  }));
  const sourceItems = (summary?.top_sources ?? []).map((s) => ({
    key: s.src_ip,
    label: s.src_ip,
    count: s.count,
    mono: true,
  }));

  return (
    <div className="stack">
      <section className="strip" aria-label="Riepilogo">
        <Stat label="Alert registrati" value={fmtNumber(summary?.total)} hint={`${fmtNumber(summary?.last_24h)} nelle ultime 24 ore`} />
        <Stat
          label="Alti e critici"
          value={fmtNumber((bySeverity.high ?? 0) + (bySeverity.critical ?? 0))}
          hint={`${fmtNumber(bySeverity.critical)} critici`}
        />
        <Stat label="Eventi al secondo" value={stats ? stats.events_per_sec : "–"} hint="media degli ultimi 5 secondi" />
        <Stat
          label="Eventi analizzati"
          value={fmtNumber(stats?.events_total)}
          hint={stats ? `attivo da ${fmtUptime(stats.uptime_seconds)}` : ""}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Alert nel tempo</h2>
          <div className="seg" role="group" aria-label="Intervallo">
            {RANGES.map(([id, label]) => (
              <button key={id} className={range === id ? "active" : ""} onClick={() => setRange(id)}>
                {label}
              </button>
            ))}
          </div>
        </div>
        <TimelineChart data={timeline} />
      </section>

      <div className="grid-2">
        <section className="panel">
          <div className="panel-head">
            <h2>Alert recenti</h2>
          </div>
          {feed.length === 0 ? (
            <div className="empty">Nessun alert finora. Il traffico è in analisi.</div>
          ) : (
            <ul className="feed">
              {feed.map((a) => (
                <li key={a.id ?? a.ts} className={`feed-item edge-${a.severity}`}>
                  <div className="feed-top">
                    <strong>{ruleLabel(a.rule)}</strong>
                    <SeverityBadge severity={a.severity} />
                    <time className="mono muted">{fmtTime(a.timestamp)}</time>
                  </div>
                  <div className="feed-body">{a.description}</div>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2>Traffico in arrivo</h2>
          </div>
          {!stats || stats.recent_events.length === 0 ? (
            <div className="empty">In attesa di pacchetti…</div>
          ) : (
            <div className="table-wrap">
              <table className="table compact">
                <thead>
                  <tr>
                    <th>Ora</th>
                    <th>Origine</th>
                    <th>Destinazione</th>
                    <th>Proto</th>
                    <th>Flag</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.recent_events.slice(0, 12).map((e, i) => (
                    <tr key={`${e.ts}-${i}`}>
                      <td className="mono nowrap">{fmtTime(e.timestamp)}</td>
                      <td className="mono">{e.src_ip}</td>
                      <td className="mono">
                        {e.dst_ip}
                        {e.dst_port != null && `:${e.dst_port}`}
                      </td>
                      <td>{e.protocol}</td>
                      <td className="mono">{e.flags || "–"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <div className="grid-2">
        <section className="panel">
          <div className="panel-head">
            <h2>Alert per regola</h2>
          </div>
          <BarList items={ruleItems} empty="Nessun dato." />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Origini più attive</h2>
          </div>
          <BarList items={sourceItems} empty="Nessun dato." />
        </section>
      </div>
    </div>
  );
}
