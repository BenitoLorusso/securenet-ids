/**
 * Configurazione di Vite per lo sviluppo del frontend e il proxy delle richieste verso il backend.
 */

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In sviluppo le chiamate /api e /ws vengono girate al backend Python (porta 8000).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8000",
      "/ws": { target: "ws://localhost:8000", ws: true },
    },
  },
});
