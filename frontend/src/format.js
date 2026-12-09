/**
 * Costanti e funzioni condivise per etichette, formattazione di date, orari e valori mostrati nell’interfaccia.
 */

export const RULE_LABELS = {
  port_scan: "Port scan",
  syn_flood: "SYN flood",
  brute_force: "Brute force",
  payload_signature: "Firma nel payload",
  blacklist: "IP in blacklist",
};

export const SEVERITY_LABELS = {
  low: "Bassa",
  medium: "Media",
  high: "Alta",
  critical: "Critica",
};

export const SEVERITIES = ["critical", "high", "medium", "low"];

export const ruleLabel = (rule) => RULE_LABELS[rule] ?? rule;

export const fmtTime = (iso) => new Date(iso).toLocaleTimeString("it-IT");

export const fmtDateTime = (iso) =>
  new Date(iso).toLocaleString("it-IT", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });

export const fmtNumber = (n) => (n ?? 0).toLocaleString("it-IT");

export function fmtUptime(seconds = 0) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return h ? `${h} h ${m} min` : `${m} min`;
}
