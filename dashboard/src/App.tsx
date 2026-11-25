import { type FormEvent, useCallback, useEffect, useState } from "react";
import * as api from "./api";
import { Bars, Deviations, Timeline } from "./charts";
import { Results } from "./Results";
import { CONTRACT, FAILURES, RPC_URL, type Status, audit, chainBatches, verifyOne } from "./verify";

const SEVERITY = { high: "بالا", medium: "متوسط", low: "پایین" } as const;
const SEV_ICON = { high: "▲", medium: "◆", low: "●" } as const;
const TRIAGE: Record<string, string> = {
  open: "باز", acknowledged: "در حال بررسی", false_positive: "هشدار کاذب", closed: "بسته",
};
const VERDICT: Record<Status, { icon: string; text: string; cls: string }> = {
  ok: { icon: "✓", text: "سالم: با زنجیره می‌خواند", cls: "good" },
  modified: { icon: "✕", text: "محتوا پس از ثبت تغییر کرده", cls: "bad" },
  batch_mismatch: { icon: "✕", text: "دسته دست‌کاری شده؛ این گزارش قابل تأیید نیست", cls: "bad" },
  missing: { icon: "✕", text: "از سرور حذف شده", cls: "bad" },
  row_mismatch: { icon: "✕", text: "هشدار نمایش‌داده‌شده با گزارش ثبت‌شده فرق دارد", cls: "bad" },
  unanchored: { icon: "…", text: "هنوز روی زنجیره نیست؛ تضمینی ندارد", cls: "warn" },
};

const when = (s: string) => new Date(s).toLocaleString("fa-IR");
const n = (x: number) => x.toLocaleString("en");
const short = (h: string) => `${h.slice(0, 10)}…${h.slice(-6)}`;

export function App() {
  const [authed, setAuthed] = useState(!!api.getKey());
  const [tab, setTab] = useState("overview");
  const onError = useCallback((e: unknown) => {
    if (e instanceof api.Unauthorized) setAuthed(false);
  }, []);
  if (!authed) return <Login onDone={() => setAuthed(true)} />;
  const tabs: [string, string][] = [
    ["overview", "وضعیت سیستم"], ["alerts", "هشدارها"], ["integrity", "صحت گزارش‌ها"], ["results", "نتایج مدل‌ها"],
  ];
  return (
    <div className="page">
      <header>
        <h1>NetProof</h1>
        <nav>
          {tabs.map(([id, t]) => (
            <button key={id} className={tab === id ? "tab on" : "tab"} aria-current={tab === id ? "page" : undefined} onClick={() => setTab(id)}>{t}</button>
          ))}
        </nav>
      </header>
      <main>
        {tab === "overview" && <Overview onError={onError} />}
        {tab === "alerts" && <Alerts onError={onError} />}
        {tab === "integrity" && <Integrity onError={onError} />}
        {tab === "results" && <Results />}
      </main>
    </div>
  );
}

function Login({ onDone }: { onDone: () => void }) {
  const [key, setKey] = useState("");
  const [err, setErr] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    api.setKey(key.trim());
    try {
      await api.stats();
      onDone();
    } catch (x) {
      api.setKey("");
      setErr(x instanceof api.Unauthorized ? "کلید معتبر نیست." : "ارتباط با سرور برقرار نشد.");
    }
  }
  return (
    <form className="login card" onSubmit={submit}>
      <h1>NetProof</h1>
      <label htmlFor="key">کلید دسترسی تحلیل‌گر</label>
      <input id="key" type="password" dir="ltr" value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off" />
      {err && <p className="bad-text" role="alert">{err}</p>}
      <button className="primary">ورود</button>
    </form>
  );
}

function usePoll<T>(fn: () => Promise<T>, onError: (e: unknown) => void, ms = 5000) {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    const run = () =>
      fn().then(
        (d) => { if (live) { setData(d); setErr(""); } },
        (e) => { if (live) { setErr(String(e.message || e)); onError(e); } },
      );
    run();
    const t = setInterval(run, ms);
    return () => { live = false; clearInterval(t); };
  }, [fn, onError, ms]);
  return { data, err };
}

function Overview({ onError }: { onError: (e: unknown) => void }) {
  const { data: s, err } = usePoll(api.stats, onError);
  if (!s) return <p className="muted">{err || "در حال دریافت…"}</p>;
  const tiles: [string, string, string?][] = [
    ["جریان بررسی‌شده", n(s.flows_total)],
    ["هشدار", n(s.alerts_total)],
    ["هشدار باز", n(s.by_status.open ?? 0)],
    ["گزارش", n(s.reports_total)],
    ["در انتظار ثبت روی زنجیره", n(s.reports_unanchored), s.reports_unanchored ? "warn" : undefined],
    ["دسته‌ی متناقض", n(s.batches_conflict), s.batches_conflict ? "bad" : undefined],
  ];
  return (
    <>
      <section className="tiles">
        {tiles.map(([k, v, cls]) => (
          <div className={`tile ${cls ?? ""}`} key={k}><div className="tile-label">{k}</div><div className="tile-value">{v}</div></div>
        ))}
      </section>
      <section className="card"><h2>هشدار در دقیقه</h2><Timeline data={s.timeline} /></section>
      <div className="two">
        <section className="card"><h2>مبدأهای پرهشدار</h2><Bars rows={s.top_sources.map((t) => ({ label: t.ip, value: t.alerts }))} format={n} /></section>
        <section className="card">
          <h2>شدت هشدارها</h2>
          <Bars rows={(["high", "medium", "low"] as const).map((k) => ({ label: SEVERITY[k], value: s.by_severity[k] ?? 0 }))} format={n} />
          <h2>مدل فعال</h2>
          <dl>
            <dt>نام</dt><dd dir="ltr">{s.model.name}</dd>
            <dt>SHA-256</dt><dd dir="ltr" className="mono" title={s.model.sha256}>{short(s.model.sha256)}</dd>
            {s.model.detectors.map((d) => <Pair key={d.name} k={d.name} v={d.threshold.toPrecision(4)} />)}
          </dl>
        </section>
      </div>
    </>
  );
}

const Pair = ({ k, v }: { k: string; v: string }) => (<><dt dir="ltr">{k}</dt><dd>آستانه <bdi dir="ltr">{v}</bdi></dd></>);

function Alerts({ onError }: { onError: (e: unknown) => void }) {
  const limit = 25;
  const [f, setF] = useState({ status: "", severity: "", offset: 0, limit });
  const [open, setOpen] = useState<string | null>(null);
  const load = useCallback(() => api.alerts(f), [f]);
  const { data, err } = usePoll(load, onError);
  return (
    <>
      <div className="filters">
        <label>وضعیت <select value={f.status} onChange={(e) => setF({ ...f, status: e.target.value, offset: 0 })}>
          <option value="">همه</option>{Object.entries(TRIAGE).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select></label>
        <label>شدت <select value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value, offset: 0 })}>
          <option value="">همه</option>{Object.entries(SEVERITY).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select></label>
        {data && <span className="muted">{n(data.total)} هشدار</span>}
      </div>
      {open && <AlertDetail key={open} id={open} onClose={() => setOpen(null)} onError={onError} />}
      <section className="card scroll">
        {err && <p className="bad-text">{err}</p>}
        <table>
          <thead><tr><th>#</th><th>شدت</th><th>مبدأ</th><th>مقصد</th><th>زمان</th><th>وضعیت</th><th>زنجیره</th></tr></thead>
          <tbody>
            {data?.items.map((a) => (
              <tr key={a.id} className={open === a.id ? "sel" : ""}>
                <td><button className="link num" onClick={() => setOpen(a.id)}>{a.report_sequence}</button></td>
                <td><span className={`sev ${a.severity}`}>{SEV_ICON[a.severity]}</span> {SEVERITY[a.severity]}</td>
                <td dir="ltr" className="mono">{a.src_ip}</td>
                <td dir="ltr" className="mono">{a.dst_ip}:{a.dst_port}</td>
                <td>{when(a.created_at)}</td>
                <td>{TRIAGE[a.status]}</td>
                <td>{a.anchored ? "ثبت‌شده" : "در انتظار"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data && !data.items.length && <p className="muted">هشداری با این فیلتر نیست.</p>}
      </section>
      <div className="filters">
        <button disabled={!f.offset} onClick={() => setF({ ...f, offset: Math.max(0, f.offset - limit) })}>قبلی</button>
        <button disabled={!data || f.offset + limit >= data.total} onClick={() => setF({ ...f, offset: f.offset + limit })}>بعدی</button>
      </div>
    </>
  );
}

function AlertDetail({ id, onClose, onError }: { id: string; onClose: () => void; onError: (e: unknown) => void }) {
  const [d, setD] = useState<api.Detail | null>(null);
  const [v, setV] = useState<{ status: Status; anchoredAt?: number; hash: string | null } | null>(null);
  const [msg, setMsg] = useState("");
  const [note, setNote] = useState("");
  const load = useCallback(() => api.detail(id).then(setD, onError), [id, onError]);
  useEffect(() => { load(); }, [load]);
  if (!d) return null;
  const c = d.content;

  async function verify() {
    setMsg("در حال خواندن از زنجیره…");
    setV(null);
    try {
      setV(await verifyOne(await api.report(d!.alert.report_sequence)));
      setMsg("");
    } catch (e) {
      setMsg("بررسی انجام نشد؛ به گره‌ی بلاکچین دسترسی نیست.");
      onError(e);
    }
  }
  async function set(status: string) {
    try {
      await api.triage(id, status, note);
      setNote("");
      await load();
    } catch (e) { onError(e); }
  }
  return (
    <section className="card detail">
      <div className="detail-head"><h2>گزارش {d.alert.report_sequence}</h2><button onClick={onClose}>بستن</button></div>
      <div className="two">
        <div>
          <dl>
            <dt>جریان</dt><dd dir="ltr" className="mono">{c.flow.src_ip}:{c.flow.src_port} → {c.flow.dst_ip}:{c.flow.dst_port}</dd>
            <dt>پروتکل</dt><dd>{({ 6: "TCP", 17: "UDP" } as Record<number, string>)[c.flow.protocol] ?? c.flow.protocol}</dd>
            <dt>شروع جریان</dt><dd>{when(c.flow.start)}</dd>
            <dt>مدل</dt><dd dir="ltr" className="mono">{c.model.name} · {short(c.model.sha256)}</dd>
          </dl>
          <h3>آشکارسازها</h3>
          <table>
            <thead><tr><th>نام</th><th>امتیاز</th><th>آستانه</th><th>نتیجه</th></tr></thead>
            <tbody>{c.detectors.map((x: any) => (
              <tr key={x.name}><td dir="ltr">{x.name}</td><td className="num" dir="ltr">{(x.score_ppm / 1e6).toPrecision(4)}</td><td className="num" dir="ltr">{(x.threshold_ppm / 1e6).toPrecision(4)}</td><td>{x.fired ? "هشدار" : "—"}</td></tr>
            ))}</tbody>
          </table>
        </div>
        <div>
          <h3>فاصله از ترافیک عادی (بر حسب IQR)</h3>
          <Deviations rows={c.deviations} />
          <p className="muted small">این نمودار جریان را توصیف می‌کند و علت تصمیم مدل را ثابت نمی‌کند.</p>
        </div>
      </div>
      <h3>صحت</h3>
      <button className="primary" onClick={verify}>بررسی در همین مرورگر</button>
      {msg && <p className="muted">{msg}</p>}
      {v && (
        <p className={`verdict ${VERDICT[v.status].cls}`} role="status">
          {VERDICT[v.status].icon} {VERDICT[v.status].text}
          {v.anchoredAt ? ` — زمان ثبت: ${new Date(v.anchoredAt * 1000).toLocaleString("fa-IR")}` : ""}
        </p>
      )}
      <h3>رسیدگی</h3>
      <div className="filters">
        <input aria-label="یادداشت" placeholder="یادداشت (اختیاری)" value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />
        {Object.entries(TRIAGE).filter(([k]) => k !== d.alert.status).map(([k, t]) => <button key={k} onClick={() => set(k)}>{t}</button>)}
      </div>
      <p className="muted small">وضعیت فعلی: {TRIAGE[d.alert.status]}. وضعیت رسیدگی بخشی از گزارش ثبت‌شده نیست و قابل تغییر است.</p>
      {d.events.map((e) => <p key={e.at} className="small">{when(e.at)} · {e.actor}: {TRIAGE[e.from]} ← {TRIAGE[e.to]} {e.note && `(${e.note})`}</p>)}
    </section>
  );
}

function Integrity({ onError }: { onError: (e: unknown) => void }) {
  const { data } = usePoll(api.batches, onError);
  const [res, setRes] = useState<Awaited<ReturnType<typeof audit>> | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  async function run() {
    setBusy(true); setErr(""); setRes(null);
    try {
      // Chain first: reports anchored in between must not look missing.
      const chain = await chainBatches();
      setRes(await audit(await api.allReports(), chain));
    } catch (e) {
      setErr("بررسی انجام نشد: " + String((e as Error).message).slice(0, 160));
      onError(e);
    } finally { setBusy(false); }
  }
  const counts = new Map<Status, number>();
  res?.statuses.forEach((s) => counts.set(s, (counts.get(s) ?? 0) + 1));
  const bad = res ? [...res.statuses].filter(([, s]) => FAILURES.includes(s)) : [];
  return (
    <>
      <section className="card">
        <h2>بررسی کامل</h2>
        <p>مرورگر همه‌ی گزارش‌ها را دوباره هش می‌کند و با ریشه‌هایی که مستقیم از زنجیره می‌خواند مقایسه می‌کند. نتیجه‌ی محاسبه‌ی سرور استفاده نمی‌شود.</p>
        <dl>
          <dt>قرارداد</dt><dd dir="ltr" className="mono">{CONTRACT || "تنظیم نشده"}</dd>
          <dt>گره</dt><dd dir="ltr" className="mono">{RPC_URL}</dd>
        </dl>
        <button className="primary" disabled={busy || !CONTRACT} onClick={run}>{busy ? "در حال بررسی…" : "شروع بررسی"}</button>
        {err && <p className="bad-text" role="alert">{err}</p>}
        {res && (
          <>
            <p className={`verdict ${res.intact ? "good" : "bad"}`} role="status">{res.intact ? "✓ دست‌کاری دیده نشد" : "✕ دست‌کاری کشف شد"}</p>
            <table>
              <thead><tr><th>نتیجه</th><th>تعداد</th></tr></thead>
              <tbody>{[...counts].map(([s, k]) => <tr key={s}><td>{VERDICT[s].icon} {VERDICT[s].text}</td><td className="num">{n(k)}</td></tr>)}</tbody>
            </table>
            {bad.length > 0 && <p>گزارش‌ها: <span dir="ltr" className="mono">{bad.slice(0, 30).map(([s]) => s).join(", ")}{bad.length > 30 && " …"}</span></p>}
            {res.notes.map((x) => <p key={x} className="bad-text">{x}</p>)}
          </>
        )}
      </section>
      <section className="card scroll">
        <h2>دسته‌های ثبت‌شده</h2>
        <table>
          <thead><tr><th>شناسه</th><th>گزارش‌ها</th><th>تعداد</th><th>ریشه</th><th>بلوک</th><th>gas</th><th>وضعیت</th></tr></thead>
          <tbody>{data?.map((b) => (
            <tr key={b.id}>
              <td className="num">{b.chain_batch_id ?? "—"}</td>
              <td dir="ltr" className="num">{b.first_seq}–{b.first_seq + b.count - 1}</td>
              <td className="num">{n(b.count)}</td>
              <td dir="ltr" className="mono" title={b.root}>{short(b.root)}</td>
              <td className="num">{b.block_number ?? "—"}</td>
              <td className="num">{b.gas_used ? n(b.gas_used) : "—"}</td>
              <td>{{ confirmed: "✓ ثبت‌شده", pending: "… در انتظار", conflict: "✕ متناقض" }[b.status]}</td>
            </tr>
          ))}</tbody>
        </table>
      </section>
    </>
  );
}
