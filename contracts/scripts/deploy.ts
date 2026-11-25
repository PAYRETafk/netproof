// Deploys ReportAnchor; prints one JSON line. Anchorer = NETPROOF_ANCHORER_ADDRESS
// or, on a development node, its second account.
import { network } from "hardhat";

const { ethers } = await network.create();
const signers = await ethers.getSigners();
const anchorer = process.env.NETPROOF_ANCHORER_ADDRESS || signers[1]?.address;
if (!anchorer) throw new Error("set NETPROOF_ANCHORER_ADDRESS");
const c = await ethers.deployContract("ReportAnchor", [anchorer]);
await c.waitForDeployment();
console.log(JSON.stringify({ address: await c.getAddress(), anchorer, owner: signers[0].address }));
