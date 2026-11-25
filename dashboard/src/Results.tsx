import { useEffect, useState } from "react";
import { Bars } from "./charts";

// Written by `python -m netproof.ml.report` from experiments/results.
interface Row { model: string; pr_auc: number; pr_auc_std: number; recall: number; fpr: number; precision: number; fp_per_hour: number | null }
interface Summary { protocols: { id: string; title: string; note: string; rows: Row[] }[] }

const pct = (x: number) => `${(100 * x).toFixed(x < 0.01 ? 2 : 1)}٪`;

export function Results() {
  const [d, setD] = useState<Summary | null>(null);
  const [err, setErr] = useState(false);
  useEffect(() => {
    fetch("/results.json").then((r) => (r.ok ? r.json() : Promise.reject())).then(setD, () => setErr(true));
  }, []);
  if (err) return <p className="muted">هنوز خلاصه‌ی نتایج ساخته نشده است.</p>;
  if (!d) return <p className="muted">در حال دریافت…</p>;
  return (
    <>
      {d.protocols.map((p) => (
        <section className="card" key={p.id}>
          <h2>{p.title}</h2>
          <p className="muted">{p.note}</p>
          <h3>PR-AUC (میانگین seedها)</h3>
          <Bars rows={p.rows.map((r) => ({ label: r.model, value: r.pr_auc }))} format={(x) => x.toFixed(3)} />
          <div className="scroll">
            <table>
              <thead><tr><th>مدل</th><th>PR-AUC</th><th>recall</th><th>FPR واقعی</th><th>precision</th><th>هشدار کاذب در ساعت</th></tr></thead>
              <tbody>{p.rows.map((r) => (
                <tr key={r.model}>
                  <td dir="ltr">{r.model}</td>
                  <td className="num" dir="ltr">{r.pr_auc.toFixed(3)} ± {r.pr_auc_std.toFixed(3)}</td>
                  <td className="num">{pct(r.recall)}</td>
                  <td className="num">{pct(r.fpr)}</td>
                  <td className="num">{pct(r.precision)}</td>
                  <td className="num">{r.fp_per_hour === null ? "—" : Math.round(r.fp_per_hour).toLocaleString("en")}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </section>
      ))}
    </>
  );
}
