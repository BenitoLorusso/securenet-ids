/**
 * Hook React che gestisce la connessione WebSocket, gli alert live, le statistiche e la riconnessione.
 */

import { useEffect, useState } from "react";

const UNAUTHORIZED = 4401;

/**
 * Si collega al WebSocket del backend: alert in tempo reale e statistiche di traffico.
 * Dopo la connessione invia il token come primo messaggio (non passa dall'URL).
 * Se il server chiude con 4401 il token non è più valido e si chiama onUnauthorized.
 */
/** Gestisce il flusso live dal WebSocket e restituisce stato della connessione, alert e statistiche. */
export function useLiveFeed(token, onUnauthorized, maxAlerts = 50) {
  const [connected, setConnected] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState(null);

  useEffect(() => {
    if (!token) {
      setAlerts([]);
      setStats(null);
      return undefined;
    }

    let ws;
    let retry;
    let closed = false;

    const connect = () => {
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${window.location.host}/ws/live`);
      ws.onopen = () => ws.send(JSON.stringify({ type: "auth", token }));
      ws.onclose = (event) => {
        setConnected(false);
        if (closed) return;
        if (event.code === UNAUTHORIZED) onUnauthorized?.();
        else retry = setTimeout(connect, 2000);
      };
      ws.onmessage = (event) => {
        const msg = JSON.parse(event.data);
        if (msg.type === "ready") setConnected(true);
        else if (msg.type === "alert") setAlerts((prev) => [msg.data, ...prev].slice(0, maxAlerts));
        else if (msg.type === "stats") setStats(msg.data);
      };
    };

    connect();
    return () => {
      closed = true;
      clearTimeout(retry);
      if (ws) ws.close();
    };
  }, [token, maxAlerts]); // eslint-disable-line react-hooks/exhaustive-deps

  return { connected, alerts, stats };
}
