/**
 * Badge visuale che traduce il livello di gravità in un’etichetta nell’interfaccia.
 */

import { SEVERITY_LABELS } from "../format.js";

/** Visualizza in modo compatto il livello di gravità associato a un alert. */
export default function SeverityBadge({ severity }) {
  return <span className={`sev sev-${severity}`}>{SEVERITY_LABELS[severity] ?? severity}</span>;
}
