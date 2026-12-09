/**
 * Client HTTP centralizzato: aggiunge il token alle richieste e raccoglie le chiamate agli endpoint REST.
 */

let token = null;
let onUnauthorized = () => {};

/** Il token viene impostato al login e rimosso al logout. */
export const setToken = (t) => {
  token = t;
};

/** Funzione chiamata quando il server risponde 401 a una richiesta autenticata (sessione scaduta o revocata). */
export const setUnauthorizedHandler = (fn) => {
  onUnauthorized = fn;
};

async function request(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(path, { ...options, headers });
  if (!res.ok) {
    if (res.status === 401 && token) onUnauthorized();
    let detail = res.statusText;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* risposta senza JSON */
    }
    throw new Error(detail);
  }
  return res.json();
}

const query = (params) => {
  const clean = Object.entries(params).filter(([, v]) => v !== "" && v != null);
  return new URLSearchParams(clean).toString();
};

const json = (method, body) => ({ method, body: JSON.stringify(body) });

export const api = {
  login: (username, password) => request("/api/auth/login", json("POST", { username, password })),
  me: () => request("/api/auth/me"),
  changePassword: (current_password, new_password) =>
    request("/api/auth/password", json("POST", { current_password, new_password })),

  users: () => request("/api/users"),
  createUser: (username, password, role) => request("/api/users", json("POST", { username, password, role })),
  deleteUser: (username) => request(`/api/users/${encodeURIComponent(username)}`, { method: "DELETE" }),

  alerts: (params) => request(`/api/alerts?${query(params)}`),
  clearAlerts: () => request("/api/alerts", { method: "DELETE" }),
  summary: () => request("/api/stats"),
  timeline: (range) => request(`/api/stats/timeline?range=${range}`),
  detectors: () => request("/api/detectors"),
  updateDetector: (name, body) => request(`/api/detectors/${name}`, json("PATCH", body)),
  capture: () => request("/api/capture"),
  simulate: (scenario) => request(`/api/simulate/${scenario}`, { method: "POST" }),
};
