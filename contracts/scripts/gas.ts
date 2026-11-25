// RQ5: measured gas per report, Merkle batches versus one transaction per report.
import { writeFileSync } from "node:fs";
import { network } from "hardhat";

const { ethers } = await network.create();
const [, anchorer] = await ethers.getSigners();

const deployGas = async (c: { deploymentTransaction(): any }) =>
  Number((await c.deploymentTransaction().wait()).gasUsed);

const naive = await ethers.deployContract("NaiveAnchor");
const naiveGas: number[] = [];
for (let i = 1; i <= 50; i++) {
  const r = await (await naive.anchor(i, ethers.id(`report ${i}`))).wait();
  naiveGas.push(Number(r!.gasUsed));
}

const merkle = await ethers.deployContract("ReportAnchor", [anchorer.address]);
const m = merkle.connect(anchorer) as typeof merkle;
const merkleGas: { count: number; gas: number }[] = [];
let seq = 1;
for (const count of [1, 1, 10, 100, 1000, 1024]) {
  const r = await (await m.anchor(ethers.id(`root ${seq}`), seq, count)).wait();
  merkleGas.push({ count, gas: Number(r!.gasUsed) });
  seq += count;
}

const steady = naiveGas.slice(1).reduce((a, b) => a + b, 0) / (naiveGas.length - 1);
const out = {
  deploy: { naive: await deployGas(naive), merkle: await deployGas(merkle) },
  naive_first: naiveGas[0],
  naive_per_report: steady,
  merkle: merkleGas.map((x, i) => ({ ...x, first_batch: i === 0, gas_per_report: x.gas / x.count })),
};
writeFileSync(new URL("../../experiments/results/gas.json", import.meta.url), JSON.stringify(out, null, 1) + "\n");
console.log(JSON.stringify(out, null, 1));
