#!/usr/bin/env node
/**
 * Prove the committed source is exactly what the deployed contract runs.
 *
 *   node scripts/source_parity.js <contract address>
 *
 * Two independent reads:
 *  1. `genlayer code` prints a blank line, a `Result:` marker and then the
 *     source. Strip that transport wrapper and compare the remaining text.
 *  2. The public explorer's deploy transaction carries the submitted source as
 *     base64 in `data.contract_code`. Decode it and compare the raw file bytes,
 *     including the trailing newline.
 *
 * The evidence file records both comparisons and their hashes.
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
const EXPLORER_API = `https://explorer-studio.genlayer.com/api/transactions?address=${ADDRESS}&limit=50`;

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

(async () => {
  const localRaw = fs.readFileSync(CONTRACT, "utf8");
  const local = localRaw.replace(/\n+$/, "");
  const raw = execFileSync("genlayer", ["code", ADDRESS, "--rpc", RPC], {
    encoding: "utf8",
    maxBuffer: 20 * 1024 * 1024,
  });
  const remote = stripResult(raw);
  const cliEqual = local === remote;

  let explorer = { checked: false };
  try {
    const response = await fetch(EXPLORER_API);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = await response.json();
    const deploy = (body.transactions || []).find((tx) => tx.type === 1);
    if (!deploy) throw new Error("no deploy transaction found");
    const code = deploy.data && deploy.data.contract_code;
    if (!code) throw new Error("deploy transaction has no contract_code");
    const decoded = Buffer.from(code, "base64").toString("utf8");
    explorer = {
      checked: true,
      deployTx: deploy.hash,
      equal: decoded === localRaw,
      sha256: sha256(decoded),
      chars: decoded.length,
    };
  } catch (error) {
    explorer = { checked: false, error: String((error && error.message) || error) };
  }

  const evidence = {
    contract: ADDRESS,
    command: `genlayer code ${ADDRESS} --rpc ${RPC}`,
    strip: "drop leading blank lines and the single `Result:` marker, then trailing newlines",
    cli: {
      equal: cliEqual,
      localSha256: sha256(local),
      remoteSha256: sha256(remote),
      localChars: local.length,
      remoteChars: remote.length,
    },
    explorer: {
      endpoint: EXPLORER_API,
      ...explorer,
      localRawSha256: sha256(localRaw),
      localRawChars: localRaw.length,
    },
    equal: cliEqual && explorer.checked === true && explorer.equal === true,
    checkedAt: new Date().toISOString(),
  };
  fs.mkdirSync(path.dirname(EVIDENCE), { recursive: true });
  fs.writeFileSync(EVIDENCE, JSON.stringify(evidence, null, 2));

  console.log(JSON.stringify(evidence, null, 2));
  if (!evidence.equal) {
    console.error("SOURCE PARITY FAILED");
    process.exit(1);
  }
  console.log("SOURCE PARITY OK");
})().catch((error) => {
  console.error("SOURCE PARITY FAILED:", error.message);
  process.exit(1);
});
