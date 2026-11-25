// Copies the compiled ABI to the Python package and the dashboard.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const art = JSON.parse(
  readFileSync(new URL("../artifacts/contracts/ReportAnchor.sol/ReportAnchor.json", import.meta.url), "utf8"),
);
for (const dir of ["../../src/netproof/abi/", "../../dashboard/src/abi/"]) {
  mkdirSync(new URL(dir, import.meta.url), { recursive: true });
  writeFileSync(new URL(dir + "ReportAnchor.json", import.meta.url), JSON.stringify(art.abi, null, 1) + "\n");
}
