/**
 * Modulo di accesso che invia le credenziali al backend e mostra gli eventuali errori.
 */

import { useState } from "react";
import { api } from "../api.js";

/** Raccoglie username e password e inoltra la richiesta di autenticazione. */
export default function Login({ onLogin, notice }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      onLogin(await api.login(username.trim(), password));
    } catch (err) {
      setError(err.message === "Failed to fetch" ? "Il backend non è raggiungibile." : err.message);
      setBusy(false);
    }
  };

  return (
    <div className="login-screen">
      <form className="login-card" onSubmit={submit}>
        <div className="brand login-brand">
          <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true">
            <circle cx="12" cy="12" r="10" fill="none" stroke="currentColor" strokeWidth="1.5" />
            <circle cx="12" cy="12" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" opacity=".6" />
            <circle cx="12" cy="12" r="1.8" fill="currentColor" />
          </svg>
          <span>SecureNet</span>
        </div>
        <h1>Accedi</h1>

        {notice && <p className="notice">{notice}</p>}

        <label>
          Nome utente
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoFocus
            required
          />
        </label>
        <label>
          Password
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
        </label>

        {error && (
          <p className="error-inline" role="alert">
            {error}
          </p>
        )}

        <button className="btn primary" type="submit" disabled={busy}>
          {busy ? "Accesso in corso…" : "Accedi"}
        </button>
      </form>
    </div>
  );
}
