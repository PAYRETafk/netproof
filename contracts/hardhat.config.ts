import { defineConfig } from "hardhat/config";
import toolbox from "@nomicfoundation/hardhat-toolbox-mocha-ethers";

// A public testnet is configured only when both variables are set, so nothing
// here needs a secret for local work. Never commit a private key.
const rpc = process.env.NETPROOF_RPC_URL;
const key = process.env.NETPROOF_DEPLOYER_KEY;

export default defineConfig({
  plugins: [toolbox],
  solidity: {
    version: "0.8.28",
    settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: "cancun" },
  },
  networks: {
    localhost: { type: "http", chainType: "l1", url: "http://127.0.0.1:8545" },
    ...(rpc && key
      ? { testnet: { type: "http" as const, chainType: "l1" as const, url: rpc, accounts: [key] } }
      : {}),
  },
});
