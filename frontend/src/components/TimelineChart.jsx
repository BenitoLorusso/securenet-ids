/**
 * Grafico SVG degli alert nel tempo, suddivisi per livello di gravità.
 */

import { SEVERITIES, SEVERITY_LABELS } from "../format.js";

const W = 720;
const H = 200;
const PAD = { top: 10, right: 8, bottom: 22, left: 30 };

function tickLabel(ts, bucketSeconds) {
  const d = new Date(ts * 1000);
  return bucketSeconds >= 86400
    ? d.toLocaleDateString("it-IT", { day: "2-digit", month: "2-digit" })
    : d.toLocaleTimeString("it-IT", { hour: "2-digit", minute: "2-digit" });
}

/** Barre impilate per gravità: un bucket di tempo per colonna. */
/** Disegna le serie temporali degli alert raggruppati per gravità. */
export default function TimelineChart({ data }) {
  if (!data) return <div className="empty">Caricamento…</div>;

  const { buckets, bucket_seconds: step } = data;
  const totals = buckets.map((b) => SEVERITIES.reduce((sum, s) => sum + b[s], 0));
  const max = Math.max(1, ...totals);
  const innerW = W - PAD.left - PAD.right;
  const innerH = H - PAD.top - PAD.bottom;
  const slot = innerW / buckets.length;
  const barW = Math.max(2, slot * 0.72);
  const y = (v) => PAD.top + innerH - (v / max) * innerH;
  const tickIdx = [0, Math.floor(buckets.length / 2), buckets.length - 1];

  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} className="chart" role="img" aria-label="Alert nel tempo per gravità">
        {[0, max].map((v) => (
          <g key={v}>
            <line x1={PAD.left} x2={W - PAD.right} y1={y(v)} y2={y(v)} className="grid" />
            <text x={PAD.left - 6} y={y(v) + 4} textAnchor="end" className="axis">
              {v}
            </text>
          </g>
        ))}
        {buckets.map((b, i) => {
          let acc = 0;
          const x = PAD.left + i * slot + (slot - barW) / 2;
          return (
            <g key={b.ts}>
              <title>
                {tickLabel(b.ts, step)} — {totals[i]} alert
              </title>
              {[...SEVERITIES].reverse().map((s) => {
                if (!b[s]) return null;
                const top = y(acc + b[s]);
                const height = y(acc) - top;
                acc += b[s];
                return <rect key={s} x={x} y={top} width={barW} height={height} className={`bar bar-${s}`} />;
              })}
            </g>
          );
        })}
        {tickIdx.map((i) => (
          <text
            key={i}
            x={PAD.left + i * slot + slot / 2}
            y={H - 5}
            textAnchor={i === 0 ? "start" : i === buckets.length - 1 ? "end" : "middle"}
            className="axis"
          >
            {tickLabel(buckets[i].ts, step)}
          </text>
        ))}
      </svg>
      <div className="legend">
        {SEVERITIES.map((s) => (
          <span key={s}>
            <i className={`swatch bar-${s}`} />
            {SEVERITY_LABELS[s]}
          </span>
        ))}
      </div>
    </div>
  );
}
