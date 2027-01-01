// Disposable local EpixChain accounts only. Do not use production signing keys.
import { lstatSync, readFileSync } from "node:fs";
import { ContractFactory, JsonRpcProvider, Wallet, keccak256 } from "ethers";
import { build } from "./build.mjs";

const provider = new JsonRpcProvider("http://127.0.0.1:18545", undefined, { batchMaxCount: 1 });
const chainId = 91916n;
const file = process.env.XITE_SALES_DEVNET_KEYFILE;

async function deploy() {
  if (!file) throw new Error("Set XITE_SALES_DEVNET_KEYFILE to a private devnet credentials file.");
  const stat = lstatSync(file);
  if (!stat.isFile() || (stat.mode & 0o077) !== 0) throw new Error("Require a private, regular key file.");
  if ((await provider.getNetwork()).chainId !== chainId) throw new Error("Wrong local EVM chain.");
  const status = await fetch("http://127.0.0.1:28657/status", { redirect: "error" });
  const { result } = await status.json();
  if (result.node_info.network !== "epix_91916-1") throw new Error("Wrong local consensus network.");

  const { deployer } = JSON.parse(readFileSync(file, "utf8"));
  const wallet = new Wallet(deployer.privateKey, provider);
  if (wallet.address !== deployer.address) throw new Error("Unexpected deployer address.");
  const { abi, bytecode, codeHash } = build();
  const factory = new ContractFactory(abi, bytecode, wallet);
  const contract = await factory.deploy({ chainId, type: 0, gasPrice: 1000000000n, gasLimit: 2000000n });
  const tx = contract.deploymentTransaction();
  const receipt = await tx.wait(1, 90000);
  const address = await contract.getAddress();
  if (keccak256(await provider.getCode(address)) !== codeHash) throw new Error("Runtime verification failed.");
  console.log(JSON.stringify({ chainId: Number(chainId), address, codeHash, tx: tx.hash, block: receipt.blockNumber }));
}

try {
  await deploy();
} catch (error) {
  // Wallet parsing errors can contain supplied material.
  console.error("Devnet deployment failed. Check the local network, account, balance and transaction receipt.",
    error.code ?? "");
  process.exitCode = 1;
} finally {
  provider.destroy();
}
