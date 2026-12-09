/**
 * Tabella interattiva degli alert con espansione dei dettagli tecnici.
 */

import { Fragment, useState } from "react";
import SeverityBadge from "./SeverityBadge.jsx";
import { fmtDateTime, ruleLabel } from "../format.js";

/** Tabella alert; cliccando una riga si espandono i dettagli tecnici. */
/** Visualizza gli alert in forma tabellare e permette di espanderne i dettagli. */
export default function AlertTable({ alerts, empty = "Nessun alert." }) {
  const [open, setOpen] = useState(null);

  if (!alerts.length) return <div className="empty">{empty}</div>;

  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th>Data e ora</th>
            <th>Gravità</th>
            <th>Regola</th>
            <th>Origine</th>
            <th>Destinazione</th>
            <th>Descrizione</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((a) => {
            const isOpen = open === a.id;
            return (
              <Fragment key={a.id}>
                <tr
                  className={isOpen ? "clickable open" : "clickable"}
                  onClick={() => setOpen(isOpen ? null : a.id)}
                  onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && setOpen(isOpen ? null : a.id)}
                  tabIndex={0}
                  aria-expanded={isOpen}
                >
                  <td className="mono nowrap">{fmtDateTime(a.timestamp)}</td>
                  <td>
                    <SeverityBadge severity={a.severity} />
                  </td>
                  <td className="nowrap">{ruleLabel(a.rule)}</td>
                  <td className="mono">{a.src_ip}</td>
                  <td className="mono">{a.dst_ip}</td>
                  <td>{a.description}</td>
                </tr>
                {isOpen && (
                  <tr className="detail-row">
                    <td colSpan={6}>
                      <pre>{JSON.stringify(a.details, null, 2)}</pre>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
