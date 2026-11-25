import { useState } from "react";

/** Horizontal bars. The value sits beside each bar, so the list doubles as its table. */
export function Bars({ rows, format = String }: { rows: { label: string; value: number }[]; format?: (n: number) => string }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length) return <p className="muted">داده‌ای نیست</p>;
  return (
    <div className="bars">
      {rows.map((r) => (
        <div className="bar-row" key={r.label} title={`${r.label}: ${format(r.value)}`}>
          <span className="bar-label" dir="ltr">{r.label}</span>
          <span className="bar-track">
            <span className="bar" style={{ width: `${(100 * r.value) / max}%` }} />
          </span>
          <span className="num">{format(r.value)}</span>
        </div>
      ))}
    </div>
  );
}

/** Signed deviation from normal traffic, in IQRs. */
export function Deviations({ rows }: { rows: { feature: string; iqr_milli: number }[] }) {
  const max = Math.max(1, ...rows.map((r) => Math.abs(r.iqr_milli)));
  if (!rows.length) return <p className="muted">هیچ ویژگی بیش از یک IQR از حالت عادی فاصله ندارد.</p>;
  return (
    <div className="bars" dir="ltr">
      {rows.map((r) => {
        const w = (50 * Math.abs(r.iqr_milli)) / max;
        const neg = r.iqr_milli < 0;
        return (
          <div className="bar-row" key={r.feature}>
            <span className="bar-label">{r.feature}</span>
            <span className="bar-track diverging">
              <span className={neg ? "bar neg" : "bar pos"} style={{ width: `${w}%`, [neg ? "right" : "left"]: "50%" }} />
            </span>
            <span className="num">{(r.iqr_milli / 1000).toFixed(1)}</span>
          </div>
        );
      })}
    </div>
  );
}

/** Alerts per minute, as columns with a hover readout. */
export function Timeline({ data }: { data: { minute: string; alerts: number }[] }) {
  const [hover, setHover] = useState<number | null>(null);
  if (!data.length) return <p className="muted">هنوز هشداری ثبت نشده است</p>;
  const W = 640, H = 160, left = 44, bottom = 22, top = 10;
  const max = Math.max(...data.map((d) => d.alerts));
  const pow = 10 ** Math.floor(Math.log10(max));
  const step = [1, 2, 5, 10].map((k) => (k * pow) / 2).find((s) => max / s <= 4 && Number.isInteger(s)) ?? Math.ceil(max / 3);
  const ymax = Math.ceil(max / step) * step;
  const slot = (W - left) / data.length;
  const bw = Math.min(24, Math.max(1, slot - 2));
  const y = (v: number) => top + (H - bottom - top) * (1 - v / ymax);
  const time = (s: string) => new Date(s).toLocaleTimeString("fa-IR", { hour: "2-digit", minute: "2-digit" });
  const x = (i: number) => left + slot * i + (slot - bw) / 2;
  const labels = new Set([0, Math.floor((data.length - 1) / 2), data.length - 1]);
  return (
    <div className="chart" dir="ltr" onMouseLeave={() => setHover(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="تعداد هشدار در دقیقه">
        {Array.from({ length: Math.round(ymax / step) + 1 }, (_, i) => i * step).map((v) => (
          <g key={v}>
            <line x1={left} x2={W} y1={y(v)} y2={y(v)} className={v ? "grid" : "axis"} />
            <text x={left - 6} y={y(v) + 4} textAnchor="end" className="tick">{v.toLocaleString("en")}</text>
          </g>
        ))}
        {data.map((d, i) => {
          const h = y(0) - y(d.alerts), r = Math.min(4, h, bw / 2);
          return (
            <g key={d.minute}>
              <path
                className={hover === i ? "col hot" : "col"}
                d={`M${x(i)},${y(0)} V${y(d.alerts) + r} Q${x(i)},${y(d.alerts)} ${x(i) + r},${y(d.alerts)} H${x(i) + bw - r} Q${x(i) + bw},${y(d.alerts)} ${x(i) + bw},${y(d.alerts) + r} V${y(0)} Z`}
              />
              {labels.has(i) && (
                <text x={x(i) + bw / 2} y={H - 6} textAnchor={data.length > 1 && i === data.length - 1 ? "end" : "middle"} className="tick">{time(d.minute)}</text>
              )}
              <rect x={left + slot * i} y={0} width={slot} height={H} fill="transparent" onMouseEnter={() => setHover(i)} />
            </g>
          );
        })}
      </svg>
      <div className="readout" dir="rtl">
        {hover === null ? "برای دیدن مقدار، نشانگر را روی ستون ببرید" : `${time(data[hover].minute)} — ${data[hover].alerts} هشدار`}
      </div>
    </div>
  );
}
