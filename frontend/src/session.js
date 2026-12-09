/**
 * Gestione della sessione lato client tramite sessionStorage.
 */

// La sessione vive in sessionStorage: chiudendo la scheda del browser si esce.
const KEY = "securenet.session";

export function loadSession() {
  try {
    const raw = sessionStorage.getItem(KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function saveSession(session) {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(session));
  } catch {
    /* storage non disponibile: la sessione resta valida solo finché la pagina è aperta */
  }
}

export function clearSession() {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    /* niente da fare */
  }
}
