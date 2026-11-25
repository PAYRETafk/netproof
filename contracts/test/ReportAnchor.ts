import { expect } from "chai";
import { readFileSync } from "node:fs";
import { network } from "hardhat";

const { ethers } = await network.create();

const vectors = JSON.parse(
  readFileSync(new URL("../../tests/vectors/merkle.json", import.meta.url), "utf8"),
) as { firstSeq: number; contentHashes: string[]; root: string; proofs: string[][] }[];

const ROOT = ethers.id("root");

async function deploy() {
  const [owner, anchorer, stranger] = await ethers.getSigners();
  const c = await ethers.deployContract("ReportAnchor", [anchorer.address]);
  return { c, as: c.connect(anchorer) as typeof c, owner, anchorer, stranger };
}

describe("ReportAnchor", () => {
  describe("anchoring", () => {
    it("stores a batch and advances the sequence", async () => {
      const { as, c, anchorer } = await deploy();
      await expect(as.anchor(ROOT, 1, 10))
        .to.emit(c, "BatchAnchored")
        .withArgs(0, ROOT, 1, 10, anchorer.address);
      expect(await c.nextSeq()).to.equal(11);
      expect(await c.batchCount()).to.equal(1);
      const b = await c.getBatch(0);
      expect(b.root).to.equal(ROOT);
      expect(b.firstSeq).to.equal(1);
      expect(b.count).to.equal(10);
      expect(b.anchoredAt).to.be.greaterThan(0);
    });

    it("rejects accounts without the role, including the owner", async () => {
      const { c, stranger } = await deploy();
      await expect(c.anchor(ROOT, 1, 1)).to.be.revertedWithCustomError(c, "NotAnchorer");
      await expect(
        (c.connect(stranger) as typeof c).anchor(ROOT, 1, 1),
      ).to.be.revertedWithCustomError(c, "NotAnchorer");
    });

    it("rejects a zero root and an empty batch", async () => {
      const { as, c } = await deploy();
      await expect(as.anchor(ethers.ZeroHash, 1, 1)).to.be.revertedWithCustomError(c, "ZeroRoot");
      await expect(as.anchor(ROOT, 1, 0)).to.be.revertedWithCustomError(c, "EmptyBatch");
    });

    it("rejects gaps, overlaps and rewriting an earlier batch", async () => {
      const { as, c } = await deploy();
      await as.anchor(ROOT, 1, 5);
      for (const seq of [1, 5, 7]) {
        await expect(as.anchor(ROOT, seq, 5))
          .to.be.revertedWithCustomError(c, "SequenceGap")
          .withArgs(6, seq);
      }
    });

    it("handles the largest count", async () => {
      const { as, c } = await deploy();
      await as.anchor(ROOT, 1, 2n ** 32n - 1n);
      expect(await c.nextSeq()).to.equal(2n ** 32n);
    });
  });

  describe("verification", () => {
    it("accepts every report in the vectors produced by Python", async () => {
      const { as, c } = await deploy();
      for (const [id, v] of vectors.entries()) {
        await as.anchor(v.root, v.firstSeq, v.contentHashes.length);
        for (let i = 0; i < v.contentHashes.length; i++) {
          expect(await c.verify(id, v.firstSeq + i, v.contentHashes[i], v.proofs[i])).to.equal(true);
        }
      }
    });

    it("rejects changed content, wrong sequence, wrong proof and wrong batch", async () => {
      const { as, c } = await deploy();
      for (const v of vectors) await as.anchor(v.root, v.firstSeq, v.contentHashes.length);
      const id = 4;
      const v = vectors[id];
      const [hash, proof] = [v.contentHashes[2], v.proofs[2]];
      const seq = v.firstSeq + 2;
      expect(await c.verify(id, seq, hash, proof)).to.equal(true);
      expect(await c.verify(id, seq, ethers.id("tampered"), proof)).to.equal(false);
      expect(await c.verify(id, seq + 1, hash, proof)).to.equal(false);
      expect(await c.verify(id, seq, hash, proof.slice(1))).to.equal(false);
      expect(await c.verify(id, seq, hash, [])).to.equal(false);
      expect(await c.verify(id - 1, seq, hash, proof)).to.equal(false);
    });

    it("rejects sequences outside the batch on both sides", async () => {
      const { as, c } = await deploy();
      await as.anchor(vectors[0].root, 1, 1);
      expect(await c.verify(0, 0, vectors[0].contentHashes[0], [])).to.equal(false);
      expect(await c.verify(0, 2, vectors[0].contentHashes[0], [])).to.equal(false);
    });

    it("does not accept an internal node as a report (second preimage)", async () => {
      const { as, c } = await deploy();
      for (const v of vectors) await as.anchor(v.root, v.firstSeq, v.contentHashes.length);
      const v = vectors[4];
      // proofs[0][1] is the internal node over leaves 2 and 3.
      const inner = v.proofs[0][1];
      const rest = [v.proofs[2][1], ...v.proofs[2].slice(2)];
      expect(await c.verify(4, v.firstSeq, inner, rest)).to.equal(false);
    });

    it("reverts for an unknown batch", async () => {
      const { c } = await deploy();
      await expect(c.verify(0, 1, ROOT, [])).to.be.revertedWithCustomError(c, "UnknownBatch");
      await expect(c.getBatch(3)).to.be.revertedWithCustomError(c, "UnknownBatch").withArgs(3);
    });
  });

  describe("administration", () => {
    it("grants and revokes the anchorer role", async () => {
      const { c, as, anchorer, stranger } = await deploy();
      await expect(c.setAnchorer(stranger.address, true))
        .to.emit(c, "AnchorerSet")
        .withArgs(stranger.address, true);
      await (c.connect(stranger) as typeof c).anchor(ROOT, 1, 1);
      await c.setAnchorer(anchorer.address, false);
      await expect(as.anchor(ROOT, 2, 1)).to.be.revertedWithCustomError(c, "NotAnchorer");
    });

    it("only lets the owner administer", async () => {
      const { c, as, stranger } = await deploy();
      await expect(as.setAnchorer(stranger.address, true)).to.be.revertedWithCustomError(c, "NotOwner");
      await expect(as.transferOwnership(stranger.address)).to.be.revertedWithCustomError(c, "NotOwner");
    });

    it("rejects the zero address", async () => {
      const { c } = await deploy();
      await expect(c.setAnchorer(ethers.ZeroAddress, true)).to.be.revertedWithCustomError(c, "ZeroAddress");
      await expect(
        ethers.deployContract("ReportAnchor", [ethers.ZeroAddress]),
      ).to.be.revertedWithCustomError(c, "ZeroAddress");
    });

    it("transfers ownership in two steps", async () => {
      const { c, as, owner, stranger } = await deploy();
      const s = c.connect(stranger) as typeof c;
      await c.transferOwnership(stranger.address);
      expect(await c.owner()).to.equal(owner.address);
      await expect(as.acceptOwnership()).to.be.revertedWithCustomError(c, "NotPendingOwner");
      await s.acceptOwnership();
      expect(await c.owner()).to.equal(stranger.address);
      expect(await c.pendingOwner()).to.equal(ethers.ZeroAddress);
      await expect(c.setAnchorer(owner.address, true)).to.be.revertedWithCustomError(c, "NotOwner");
    });
  });

  it("exposes no function that could change or remove a batch", async () => {
    const { c } = await deploy();
    const writers = c.interface.fragments
      .filter((f) => f.type === "function")
      .filter((f) => !["view", "pure"].includes((f as { stateMutability?: string }).stateMutability ?? ""))
      .map((f) => (f as { name?: string }).name)
      .sort();
    expect(writers).to.deep.equal(["acceptOwnership", "anchor", "setAnchorer", "transferOwnership"]);
  });
});

describe("NaiveAnchor (baseline)", () => {
  it("records in order and rejects gaps and strangers", async () => {
    const [, stranger] = await ethers.getSigners();
    const n = await ethers.deployContract("NaiveAnchor");
    await n.anchor(1, ROOT);
    expect(await n.hashOf(1)).to.equal(ROOT);
    await expect(n.anchor(3, ROOT)).to.be.revertedWithCustomError(n, "SequenceGap").withArgs(2, 3);
    await expect((n.connect(stranger) as typeof n).anchor(2, ROOT)).to.be.revertedWithCustomError(n, "NotAnchorer");
  });
});
