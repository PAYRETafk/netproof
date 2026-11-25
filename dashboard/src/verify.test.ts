import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type Evidence, audit, canonical, climb, contentHash, featuresHash, leafHash, merkleRoot } from "./verify";
import FEATURES from "./features.json";

const read = (f: string) => JSON.parse(readFileSync(new URL(`../../tests/vectors/${f}`, import.meta.url), "utf8"));

describe("agreement with Python", () => {
  it("Merkle roots and proofs", () => {
    for (const v of read("merkle.json")) {
      const leaves = v.contentHashes.map((h: string, i: number) => leafHash(v.firstSeq + i, h));
      expect(merkleRoot(leaves)).toBe(v.root);
      leaves.forEach((l: string, i: number) => expect(climb(l, v.proofs[i])).toBe(v.root));
    }
  });

  it("content hashes", async () => {
    for (const v of read("content.json").contents) expect(await contentHash(v.content)).toBe(v.hash);
  });

  it("feature vector hash", async () => {
    const v = read("content.json").features;
    expect(await featuresHash(v.values)).toBe(v.hash);
  });
});

describe("canonical", () => {
  it("rejects floats and unsafe integers", () => {
    expect(() => canonical(1.5)).toThrow();
    expect(() => canonical(2 ** 53)).toThrow();
  });
});

async function system(n = 5) {
  const features = Object.fromEntries(FEATURES.map((f, i) => [f, i + 0.5]));
  const fh = await featuresHash(features);
  const items: Evidence[] = [];
  for (let s = 1; s <= n; s++) {
    const content = {
      kind: "alert", sequence: s, severity: "high", detectors: [{ fired: true, score_ppm: s }],
      flow: { src_ip: "1.1.1.1", dst_ip: "2.2.2.2", dst_port: 80, protocol: 6, features_sha256: fh },
    };
    items.push({
      sequence: s, content, content_hash: await contentHash(content), batch: null, proof: null,
      alert: { id: "x", src_ip: "1.1.1.1", dst_ip: "2.2.2.2", dst_port: 80, protocol: 6, severity: "high", score_ppm: s, features: { ...features } },
    });
  }
  const root = merkleRoot(items.map((i) => leafHash(i.sequence, i.content_hash)));
  return { items, batches: [{ root, firstSeq: 1, count: n, anchoredAt: 0 }] };
}

describe("audit", () => {
  it("accepts an untouched system", async () => {
    const { items, batches } = await system();
    expect((await audit(items, batches)).intact).toBe(true);
  });

  it.each([
    ["modified", (i: Evidence[]) => { i[1].content.severity = "low"; }, 2],
    ["missing", (i: Evidence[]) => { i.splice(1, 1); }, 2],
    ["modified", (i: Evidence[]) => { i[2].sequence = 2; i.splice(1, 1); }, 2],
    ["row_mismatch", (i: Evidence[]) => { i[3].alert!.src_ip = "9.9.9.9"; }, 4],
    ["row_mismatch", (i: Evidence[]) => { i[3].alert = null; }, 4],
    ["row_mismatch", (i: Evidence[]) => { i[3].alert!.features[FEATURES[0]] = 7; }, 4],
  ])("detects %s", async (status, tamper, seq) => {
    const { items, batches } = await system();
    tamper(items);
    const r = await audit(items, batches);
    expect(r.intact).toBe(false);
    expect(r.statuses.get(seq)).toBe(status);
  });

  it("detects a change whose stored hash was also recomputed", async () => {
    const { items, batches } = await system();
    items[1].content.severity = "low";
    items[1].content_hash = await contentHash(items[1].content);
    expect((await audit(items, batches)).statuses.get(2)).toBe("batch_mismatch");
  });

  it("does not let a forged extra report look anchored", async () => {
    const { items, batches } = await system();
    items.push({ ...items[0], sequence: 9 });
    const r = await audit(items, batches);
    expect(r.intact).toBe(false);
    expect(r.statuses.get(9)).toBe("unanchored");
  });
});
