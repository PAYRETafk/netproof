import type { Evidence } from "./verify";

export interface Alert {
  id: string; report_sequence: number; severity: "low" | "medium" | "high"; score_ppm: number;
  src_ip: string; dst_ip: string; dst_port: number; protocol: number;
  status: "open" | "acknowledged" | "false_positive" | "closed"; created_at: string; anchored: boolean;
}
export interface Stats {
  flows_total: number; alerts_total: number; reports_total: number; reports_unanchored: number;
  batches_conflict: number; by_status: Record<string, number>; by_severity: Record<string, number>;
  top_sources: { ip: string; alerts: number }[]; timeline: { minute: string; alerts: number }[];
  model: { name: string; sha256: string; detectors: { name: string; threshold: number }[] };
}
export interface Batch {
  id: number; chain_batch_id: number | null; first_seq: number; count: number; root: string;
  status: string; tx_hash: string | null; block_number: number | null; gas_used: number | null;
  confirmed_at: string | null;
}
export interface Detail {
  alert: Alert; content: any; features: Record<string, number>;
  events: { actor: string; from: string; to: string; note: string; at: string }[];
}

// sessionStorage: the key is gone when the tab closes.
export const getKey = () => sessionStorage.getItem("netproof-key") ?? "";
export const setKey = (k: string) => sessionStorage.setItem("netproof-key", k);

export class Unauthorized extends Error {}

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const r = await fetch(`/api/v1${path}`, { ...init, headers: { "X-API-Key": getKey(), ...init.headers } });
  if (r.status === 401) throw new Unauthorized();
  if (!r.ok) throw new Error(`خطای ${r.status} از سرور`);
  return r.json();
}

export const stats = () => call<Stats>("/stats");
export const batches = () => call<Batch[]>("/batches?limit=200");
export const detail = (id: string) => call<Detail>(`/alerts/${id}`);
export const report = (seq: number) => call<Evidence>(`/reports/${seq}`);
export const alerts = (f: { status: string; severity: string; offset: number; limit: number }) => {
  const q = new URLSearchParams({ offset: String(f.offset), limit: String(f.limit) });
  if (f.status) q.set("status", f.status);
  if (f.severity) q.set("severity", f.severity);
  return call<{ total: number; items: Alert[] }>(`/alerts?${q}`);
};
export const triage = (id: string, status: string, note: string) =>
  call<Alert>(`/alerts/${id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status, note }),
  });

export async function allReports(): Promise<Evidence[]> {
  const out: Evidence[] = [];
  for (let first = 1; ; ) {
    const { items } = await call<{ items: Evidence[] }>(`/reports?first=${first}&limit=1000`);
    out.push(...items);
    if (items.length < 1000) return out;
    first = items[items.length - 1].sequence + 1;
  }
}
