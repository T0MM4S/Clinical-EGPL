// Usage: node tests/web/parity_cli.mjs <jsonl path>  -> prints the JS verifyChain result as JSON.
import { readFileSync } from "node:fs";
import Chain from "../../web/chain.js";

const text = readFileSync(process.argv[2], "utf8");
const records = text.split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l));
console.log(JSON.stringify(await Chain.verifyChain(records)));
