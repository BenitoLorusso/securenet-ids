/**
 * Schermata di consultazione e configurazione delle strategie di rilevamento e dei test simulati.
 */

import { useEffect, useState } from "react";
import { api } from "../api.js";

const PARAM_LABELS = {
  threshold: "Soglia",
  window_seconds: "Finestra (secondi)",
  auth_ports: "Porte di autenticazione",
  signatures: "Firme attive",
  ips: "IP in blacklist",
};

const toDraft = (params) =>
  Object.fromEntries(Object.entries(params).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : String(v)]));

function DetectorCard({ detector, onChange, readOnly }) {
  const [draft, setDraft] = useState(() => toDraft(detector.params));
  const [status, setStatus] = useState(null);

  const send = async (body, okMessage) => {
    try {
      const updated = await api.updateDetector(detector.name, body);
      onChange(updated);
      setDraft(toDraft(updated.params));
      setStatus({ ok: true, text: okMessage });
    } catch (e) {
      setStatus({ ok: false, text: e.message });
    }
  };

  const save = (e) => {
    e.preventDefault();
    const params = {};
    for (const [key, value] of Object.entries(draft)) {
      // I numeri vengono convertiti dal backend; le liste arrivano come testo separato da virgole.
      params[key] = value;
    }
    send({ params }, "Parametri salvati");
  };

  return (
    <article className={detector.enabled ? "detector" : "detector off"}>
      <div className="detector-head">
        <div>
          <h3>{detector.label}</h3>
          <p className="muted">{detector.description}</p>
        </div>
        <label className="switch">
          <input
            type="checkbox"
            checked={detector.enabled}
            disabled={readOnly}
            onChange={(e) => send({ enabled: e.target.checked }, e.target.checked ? "Attivato" : "Disattivato")}
          />
          <span className="switch-track" />
          <span className="visually-hidden">Attiva {detector.label}</span>
        </label>
      </div>

      <form onSubmit={save} className="params">
        {Object.keys(detector.params).map((key) => (
          <label key={key}>
            {PARAM_LABELS[key] ?? key}
            <input
              className="mono"
              value={draft[key] ?? ""}
              disabled={readOnly}
              onChange={(e) => setDraft({ ...draft, [key]: e.target.value })}
            />
          </label>
        ))}
        {!readOnly && (
          <div className="params-actions">
            <button className="btn" type="submit">
              Salva parametri
            </button>
            {status && <span className={status.ok ? "ok" : "error-inline"}>{status.text}</span>}
          </div>
        )}
      </form>
    </article>
  );
}

function SimulatorPanel({ capture }) {
  const [message, setMessage] = useState("");

  const run = async (scenario, label) => {
    try {
      await api.simulate(scenario);
      setMessage(`Avviata la simulazione: ${label}`);
    } catch (e) {
      setMessage(e.message);
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Simulatore di attacchi</h2>
      </div>
      <p className="muted">
        Genera traffico malevolo sintetico per vedere come reagiscono i rilevatori. Gli alert compaiono nella
        dashboard e nello storico.
      </p>
      <div className="sim-buttons">
        {capture.scenarios.map((s) => (
          <button key={s.name} className="btn" onClick={() => run(s.name, s.label)}>
            {s.label}
          </button>
        ))}
      </div>
      {message && <p className="muted" role="status">{message}</p>}
    </section>
  );
}

/** Visualizza le strategie disponibili e consente agli amministratori di modificarne lo stato e i parametri. */
export default function Detectors({ readOnly = false }) {
  const [detectors, setDetectors] = useState(null);
  const [capture, setCapture] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.detectors().then(setDetectors).catch((e) => setError(e.message));
    api.capture().then(setCapture).catch(() => {});
  }, []);

  const replace = (updated) =>
    setDetectors((list) => list.map((d) => (d.name === updated.name ? updated : d)));

  if (error) return <div className="error">Impossibile caricare i rilevatori: {error}</div>;
  if (!detectors) return <div className="empty">Caricamento…</div>;

  return (
    <div className="stack">
      {capture && (
        <p className="muted">
          Sorgente dei pacchetti:{" "}
          <strong>{capture.mode === "live" ? "cattura reale con Scapy" : "simulatore di traffico"}</strong>
          {capture.running ? "" : " (non attiva)"}
        </p>
      )}
      {readOnly && (
        <p className="muted">Con il tuo ruolo puoi vedere la configurazione dei rilevatori, ma solo un amministratore può modificarla.</p>
      )}
      <div className="detectors">
        {detectors.map((d) => (
          <DetectorCard key={d.name} detector={d} onChange={replace} readOnly={readOnly} />
        ))}
      </div>
      {!readOnly && capture && capture.scenarios.length > 0 && <SimulatorPanel capture={capture} />}
    </div>
  );
}
