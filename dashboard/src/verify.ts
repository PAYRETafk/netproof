// Verification in the browser. Trusts this code and the chain, not the API.
// Mirrors src/netproof/integrity/*.py; both are checked against tests/vectors.
import { AbiCoder, Contract, JsonRpcProvider, concat, getBytes, hexlify, keccak256 } from "ethers";
import abi from "./abi/ReportAnchor.json";
import FEATURES from "./features.json";

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

/** RFC 8785 for the subset used in reports: no floats, safe integers only. */
export function canonical(v: Json): string {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("not canonical");
    return Object.is(v, -0) ? "0" : String(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  // Default sort compares UTF-16 code units, which is what RFC 8785 requires.
  const keys = Object.keys(v).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
}

async function sha256(data: Uint8Array<ArrayBuffer>): Promise<string> {
  return hexlify(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
}

export const contentHash = (c: Json) => sha256(new TextEncoder().encode(canonical(c)));

export function leafHash(sequence: number, hash: string): string {
  return keccak256(keccak256(AbiCoder.defaultAbiCoder().encode(["uint64", "bytes32"], [sequence, hash])));
}

const node = (a: string, b: string) => keccak256(concat(BigInt(a) < BigInt(b) ? [a, b] : [b, a]));

export function merkleRoot(leaves: string[]): string {
  let level = leaves;
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i + 1 < level.length; i += 2) next.push(node(level[i], level[i + 1]));
    if (level.length % 2) next.push(level[level.length - 1]);
    level = next;
  }
  return level[0];
}

export const climb = (leaf: string, proof: string[]) => proof.reduce(node, leaf);

export async function featuresHash(features: Record<string, number>): Promise<string> {
  const view = new DataView(new ArrayBuffer(8 * FEATURES.length));
  FEATURES.forEach((f, i) => view.setFloat64(8 * i, features[f], true));
  return (await sha256(new Uint8Array(view.buffer))).slice(2);
}

export interface AlertRow {
  id: string; src_ip: string; dst_ip: string; dst_port: number; protocol: number;
  severity: string; score_ppm: number; features: Record<string, number>;
}
export interface Evidence {
  sequence: number;
  content: any;
  content_hash: string;
  batch: { chain_batch_id: number; status: string } | null;
  proof: string[] | null;
  alert: AlertRow | null;
}
export interface ChainBatch { root: string; firstSeq: number; count: number; anchoredAt: number }
export type Status = "ok" | "modified" | "batch_mismatch" | "missing" | "row_mismatch" | "unanchored";
export const FAILURES: Status[] = ["modified", "batch_mismatch", "missing", "row_mismatch"];

async function rowMatches(e: Evidence): Promise<boolean> {
  const { content: c, alert: a } = e;
  if (c.kind !== "alert") return a === null;
  if (!a) return false;
  const f = c.flow;
  return (
    a.src_ip === f.src_ip && a.dst_ip === f.dst_ip && a.dst_port === f.dst_port && a.protocol === f.protocol &&
    a.severity === c.severity &&
    c.detectors.some((d: any) => d.fired && d.score_ppm === a.score_ppm) &&
    (await featuresHash(a.features)) === f.features_sha256
  );
}

async function ownHash(e: Evidence): Promise<string | null> {
  try {
    return e.content.sequence === e.sequence ? await contentHash(e.content) : null;
  } catch {
    return null;
  }
}

export async function audit(items: Evidence[], batches: ChainBatch[]) {
  const bySeq = new Map(items.map((i) => [i.sequence, i]));
  const hashes = new Map<number, string | null>();
  for (const i of items) hashes.set(i.sequence, await ownHash(i));
  const statuses = new Map<number, Status>();
  const notes: string[] = [];
  let expected = 1;

  for (const [id, b] of batches.entries()) {
    if (b.firstSeq !== expected) notes.push(`دسته‌ی ${id} از ${b.firstSeq} شروع می‌شود، نه ${expected}`);
    expected = b.firstSeq + b.count;
    const seqs = Array.from({ length: b.count }, (_, i) => b.firstSeq + i);
    const complete = seqs.every((s) => hashes.get(s));
    const intact = complete && merkleRoot(seqs.map((s) => leafHash(s, hashes.get(s)!))) === b.root;
    for (const s of seqs) {
      const e = bySeq.get(s);
      const h = hashes.get(s);
      if (!e) statuses.set(s, "missing");
      else if (intact || (h && e.proof && climb(leafHash(s, h), e.proof) === b.root))
        statuses.set(s, (await rowMatches(e)) ? "ok" : "row_mismatch");
      else statuses.set(s, !h || h !== e.content_hash ? "modified" : "batch_mismatch");
    }
  }
  const tail = [...bySeq.keys()].filter((s) => s >= expected).sort((a, b) => a - b);
  tail.forEach((s) => statuses.set(s, "unanchored"));
  if (tail.some((s, i) => s !== expected + i)) notes.push("در گزارش‌های ثبت‌نشده شکاف هست");
  const intact = !notes.length && ![...statuses.values()].some((s) => FAILURES.includes(s));
  return { statuses, notes, intact };
}

// The contract address is fixed at build time. Asking the API for it would let a
// compromised server point the browser at a contract of its own.
export const CONTRACT: string = import.meta.env.VITE_CONTRACT_ADDRESS ?? "";
export const RPC_URL: string = import.meta.env.VITE_RPC_URL ?? "http://127.0.0.1:8545";

const contract = () =>
  new Contract(CONTRACT, abi, new JsonRpcProvider(RPC_URL, undefined, { staticNetwork: true }));

const toBatch = (b: any): ChainBatch => ({
  root: b.root, firstSeq: Number(b.firstSeq), count: Number(b.count), anchoredAt: Number(b.anchoredAt),
});

export async function chainBatches(): Promise<ChainBatch[]> {
  const c = contract();
  const n = Number(await c.batchCount());
  const out: ChainBatch[] = [];
  for (let i = 0; i < n; i += 25) {
    const ids = Array.from({ length: Math.min(25, n - i) }, (_, k) => i + k);
    out.push(...(await Promise.all(ids.map(async (id) => toBatch(await c.getBatch(id))))));
  }
  return out;
}

export async function verifyOne(e: Evidence): Promise<{ status: Status; anchoredAt?: number; hash: string | null }> {
  const hash = await ownHash(e);
  // Found by sequence on the chain itself, so the API cannot pick a batch or
  // claim that an anchored report is still waiting.
  const b = (await chainBatches()).find((x) => e.sequence >= x.firstSeq && e.sequence < x.firstSeq + x.count);
  if (!b) return { status: "unanchored", hash };
  if (!hash || hash !== e.content_hash) return { status: "modified", hash, anchoredAt: b.anchoredAt };
  if (!e.proof || climb(leafHash(e.sequence, hash), e.proof) !== b.root)
    return { status: "batch_mismatch", hash, anchoredAt: b.anchoredAt };
  return { status: (await rowMatches(e)) ? "ok" : "row_mismatch", hash, anchoredAt: b.anchoredAt };
}

export { getBytes };
