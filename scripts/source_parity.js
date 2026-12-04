#!/usr/bin/env node
/**
 * Prove the committed source is exactly what the deployed contract runs.
 *
 *   node scripts/source_parity.js <contract address>
 *
 * `genlayer code` prints a blank line, a `Result:` marker and then the source.
 * Strip that transport wrapper, then compare the remaining bytes with the
 * committed file. The evidence file records both hashes and the command.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");

const ADDRESS = process.argv[2];
if (!ADDRESS || !/^0x[0-9a-fA-F]{40}$/.test(ADDRESS)) {
  console.error("usage: node scripts/source_parity.js <0x contract address>");
  process.exit(1);
}

const ROOT = path.resolve(__dirname, "..");
const CONTRACT = path.join(ROOT, "contracts/dependency_gate.py");
const EVIDENCE = path.join(ROOT, "evidence", "source-parity.json");
const RPC = "https://studio.genlayer.com/api";

function sha256(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function stripResult(text) {
  const lines = text.split(/\r?\n/);
  while (lines.length && lines[0].trim() === "") lines.shift();
  if (!lines.length || lines[0].trim() !== "Result:") {
    throw new Error(`unexpected genlayer code output head: ${JSON.stringify(lines.slice(0, 3))}`);
  }
  lines.shift();
  return lines.join("\n").replace(/\n+$/, "");
}

const localRaw = fs.readFileSync(CONTRACT, "utf8");
const local = localRaw.replace(/\n+$/, "");
const raw = execFileSync("genlayer", ["code", ADDRESS, "--rpc", RPC], {
  encoding: "utf8",
  maxBuffer: 20 * 1024 * 1024,
});
const remote = stripResult(raw);

const equal = local === remote;
const evidence = {
  contract: ADDRESS,
  command: `genlayer code ${ADDRESS} --rpc ${RPC}`,
  strip: "drop leading blank lines and the single `Result:` marker, then trailing newlines",
  equal,
  localRawSha256: sha256(localRaw),
  localSha256: sha256(local),
  remoteSha256: sha256(remote),
  localChars: local.length,
  remoteChars: remote.length,
  checkedAt: new Date().toISOString(),
};
fs.mkdirSync(path.dirname(EVIDENCE), { recursive: true });
fs.writeFileSync(EVIDENCE, JSON.stringify(evidence, null, 2));

console.log(JSON.stringify(evidence, null, 2));
if (!equal) {
  console.error("SOURCE PARITY FAILED");
  process.exit(1);
}
console.log("SOURCE PARITY OK");
