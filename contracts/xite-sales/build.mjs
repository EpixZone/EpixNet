// Compile in memory with fixed settings. No imports or downloaded sources.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { keccak256 } from "ethers";
import solc from "solc";

export function compile(name, content) {
  const input = {
    language: "Solidity",
    sources: { [name + ".sol"]: { content } },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: "paris",
      metadata: { appendCBOR: false },
      outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] } }
    }
  };
  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  if (output.errors?.length) {
    throw new Error(output.errors.map(error => error.formattedMessage).join("\n"));
  }
  const { abi, evm } = output.contracts[name + ".sol"][name];
  const bytecode = "0x" + evm.bytecode.object;
  const runtime = "0x" + evm.deployedBytecode.object;
  return { abi, bytecode, runtime, codeHash: keccak256(runtime), compiler: solc.version() };
}

export function build() {
  return compile("XiteSales", readFileSync(new URL("XiteSales.sol", import.meta.url), "utf8"));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(build(), null, 2));
}
