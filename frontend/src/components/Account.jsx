/**
 * Gestione dell’account: cambio password e amministrazione degli utenti.
 */

import { useEffect, useState } from "react";
import { api } from "../api.js";
import { fmtDateTime } from "../format.js";

const ROLE_LABELS = { admin: "Amministratore", viewer: "Sola lettura" };

function PasswordForm() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [status, setStatus] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    if (next !== repeat) {
      setStatus({ ok: false, text: "Le due nuove password non coincidono." });
      return;
    }
    try {
      await api.changePassword(current, next);
      setCurrent("");
      setNext("");
      setRepeat("");
      setStatus({ ok: true, text: "Password aggiornata." });
    } catch (err) {
      setStatus({ ok: false, text: err.message });
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Cambia password</h2>
      </div>
      <form className="params narrow" onSubmit={submit}>
        <label>
          Password attuale
          <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
        </label>
        <label>
          Nuova password (almeno 8 caratteri)
          <input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required minLength={8} />
        </label>
        <label>
          Ripeti la nuova password
          <input type="password" value={repeat} onChange={(e) => setRepeat(e.target.value)} autoComplete="new-password" required minLength={8} />
        </label>
        <div className="params-actions">
          <button className="btn" type="submit">
            Salva password
          </button>
          {status && <span className={status.ok ? "ok" : "error-inline"}>{status.text}</span>}
        </div>
      </form>
    </section>
  );
}

function UsersPanel({ me }) {
  const [users, setUsers] = useState(null);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ username: "", password: "", role: "viewer" });
  const [status, setStatus] = useState(null);

  const load = () =>
    api
      .users()
      .then(setUsers)
      .catch((e) => setError(e.message));

  useEffect(() => {
    load();
  }, []);

  const create = async (e) => {
    e.preventDefault();
    try {
      await api.createUser(form.username.trim(), form.password, form.role);
      setStatus({ ok: true, text: `Utente ${form.username.trim()} creato.` });
      setForm({ username: "", password: "", role: "viewer" });
      load();
    } catch (err) {
      setStatus({ ok: false, text: err.message });
    }
  };

  const remove = async (username) => {
    if (!window.confirm(`Eliminare l'utente ${username}? Perderà subito l'accesso.`)) return;
    try {
      await api.deleteUser(username);
      load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Utenti</h2>
      </div>
      {error && <div className="error">{error}</div>}
      {users && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Nome utente</th>
                <th>Ruolo</th>
                <th>Creato il</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.username}>
                  <td className="mono">
                    {u.username}
                    {u.username === me.username && <span className="muted"> (tu)</span>}
                  </td>
                  <td>{ROLE_LABELS[u.role] ?? u.role}</td>
                  <td className="mono nowrap">{fmtDateTime(new Date(u.created_at * 1000).toISOString())}</td>
                  <td className="right">
                    {u.username !== me.username && (
                      <button className="btn danger" onClick={() => remove(u.username)}>
                        Elimina
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <form className="filters new-user" onSubmit={create}>
        <label>
          Nome utente
          <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} autoComplete="off" required />
        </label>
        <label>
          Password iniziale
          <input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} autoComplete="new-password" required minLength={8} />
        </label>
        <label>
          Ruolo
          <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            <option value="viewer">{ROLE_LABELS.viewer}</option>
            <option value="admin">{ROLE_LABELS.admin}</option>
          </select>
        </label>
        <button className="btn" type="submit">
          Crea utente
        </button>
        {status && <span className={status.ok ? "ok" : "error-inline"}>{status.text}</span>}
      </form>
    </section>
  );
}

/** Permette di modificare la password e, per gli amministratori, gestire gli utenti. */
export default function Account({ user }) {
  return (
    <div className="stack">
      <section className="panel">
        <div className="panel-head">
          <h2>Il tuo account</h2>
        </div>
        <p>
          Sei collegato come <strong className="mono">{user.username}</strong> ({ROLE_LABELS[user.role] ?? user.role}).
        </p>
        {user.role !== "admin" && (
          <p className="muted">Con questo ruolo puoi consultare alert e statistiche, ma non modificare rilevatori o storico.</p>
        )}
      </section>
      <PasswordForm />
      {user.role === "admin" && <UsersPanel me={user} />}
    </div>
  );
}
