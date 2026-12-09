/**
 * Componente radice che coordina autenticazione, navigazione tra sezioni e dati in tempo reale.
 */

import { useCallback, useEffect, useState } from "react";
import Dashboard from "./components/Dashboard.jsx";
import History from "./components/History.jsx";
import Detectors from "./components/Detectors.jsx";
import Account from "./components/Account.jsx";
import Login from "./components/Login.jsx";
import { setToken, setUnauthorizedHandler } from "./api.js";
import { clearSession, loadSession, saveSession } from "./session.js";
import { useLiveFeed } from "./hooks/useLiveFeed.js";

const TABS = [
  ["dashboard", "Dashboard"],
  ["history", "Storico"],
  ["detectors", "Rilevatori"],
  ["account", "Account"],
];

const initialSession = () => {
  const s = loadSession();
  setToken(s?.token ?? null);
  return s;
};

/** Componente principale dell’applicazione: gestisce lo stato di accesso e seleziona la vista da mostrare. */
export default function App() {
  const [session, setSession] = useState(initialSession);
  const [tab, setTab] = useState("dashboard");
  const [notice, setNotice] = useState("");

  const logout = useCallback((message = "") => {
    setToken(null);
    clearSession();
    setSession(null);
    setTab("dashboard");
    setNotice(typeof message === "string" ? message : "");
  }, []);

  const expired = useCallback(() => logout("La sessione è scaduta: accedi di nuovo."), [logout]);

  useEffect(() => setUnauthorizedHandler(expired), [expired]);

  const live = useLiveFeed(session?.token ?? null, expired);

  const onLogin = (result) => {
    const next = { token: result.token, user: result.user };
    setToken(next.token);
    saveSession(next);
    setNotice("");
    setSession(next);
  };

  if (!session) return <Login onLogin={onLogin} notice={notice} />;

  const { user } = session;
  const isAdmin = user.role === "admin";

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="12" cy="12" r="10" fill="none" stroke="currentColor" strokeWidth="1.5" />
            <circle cx="12" cy="12" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" opacity=".6" />
            <circle cx="12" cy="12" r="1.8" fill="currentColor" />
          </svg>
          <span>SecureNet</span>
        </div>
        <nav className="tabs" aria-label="Sezioni">
          {TABS.map(([id, label]) => (
            <button
              key={id}
              className={tab === id ? "tab active" : "tab"}
              aria-current={tab === id ? "page" : undefined}
              onClick={() => setTab(id)}
            >
              {label}
            </button>
          ))}
        </nav>
        <div className="topbar-right">
          <div className={live.connected ? "conn on" : "conn off"} role="status">
            <span className="dot" />
            <span className="conn-text">{live.connected ? "In ascolto" : "Connessione in corso…"}</span>
          </div>
          <span className="who mono">{user.username}</span>
          <button className="btn" onClick={() => logout()}>
            Esci
          </button>
        </div>
      </header>

      <main className="page">
        {tab === "dashboard" && <Dashboard live={live} />}
        {tab === "history" && <History canClear={isAdmin} />}
        {tab === "detectors" && <Detectors readOnly={!isAdmin} />}
        {tab === "account" && <Account user={user} />}
      </main>
    </div>
  );
}
