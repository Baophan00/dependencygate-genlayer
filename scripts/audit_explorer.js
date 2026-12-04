#!/usr/bin/env node
/**
 * Independently audit the Studio explorer for every transaction this project
 * claims.
 *
 *   node scripts/audit_explorer.js <contract address>
 *
 * The explorer list endpoint is public and needs no auth. The audit asserts
 * that the address has exactly the deploy plus the five e2e writes, that every
 * one is FINALIZED, and that the deploy is typed as a deploy. Any extra or
 * missing hash fails the audit.
 */
const fs = require("fs");
const path = require("path");

const ADDRESS = process.argv[2];
if (!ADDRESS || !/^0x[0-9a-fA-F]{40}$/.test(ADDRESS)) {
  console.error("usage: node scripts/audit_explorer.js <0x contract address>");
  process.exit(1);
}

const ROOT = path.resolve(__dirname, "..");
const OUT = path.join(ROOT, "evidence", "explorer-audit.json");

function read(name) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, "evidence", name), "utf8"));
}

(async () => {
  const deploy = read("deploy.json");
  const e2e = read("e2e.json");
  const expected = new Set([
    deploy.deployTx,
    e2e.transactions.registerProject,
    e2e.transactions.startCleanScan,
    e2e.transactions.runCleanScan,
    e2e.transactions.startBlockedScan,
    e2e.transactions.runBlockedScan,
  ]);

  const url = `https://explorer-studio.genlayer.com/api/transactions?address=${ADDRESS}&limit=50`;
  const response = await fetch(url);
  if (!response.ok) throw new Error(`explorer HTTP ${response.status}`);
  const body = await response.json();
  const transactions = body.transactions || [];
  const hashes = new Set(transactions.map((tx) => tx.hash));

  const missing = [...expected].filter((hash) => !hashes.has(hash));
  const extra = [...hashes].filter((hash) => !expected.has(hash));
  const notFinalized = transactions.filter((tx) => tx.status !== "FINALIZED");
  const deployRows = transactions.filter((tx) => tx.type === 1);
  const writeRows = transactions.filter((tx) => tx.type === 2);

  const audit = {
    contract: ADDRESS,
    endpoint: url,
    checkedAt: new Date().toISOString(),
    transactionCount: transactions.length,
    expectedCount: expected.size,
    missing,
    extra,
    notFinalized: notFinalized.map((tx) => ({ hash: tx.hash, status: tx.status })),
    deployCount: deployRows.length,
    writeCount: writeRows.length,
    transactions: transactions.map((tx) => ({
      hash: tx.hash,
      type: tx.type,
      status: tx.status,
      from: tx.from_address,
      to: tx.to_address,
      explorer: `https://explorer-studio.genlayer.com/tx/${tx.hash}`,
    })),
  };
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify(audit, null, 2));
  console.log(JSON.stringify(audit, null, 2));

  if (
    missing.length ||
    extra.length ||
    notFinalized.length ||
    deployRows.length !== 1 ||
    writeRows.length !== 5
  ) {
    console.error("EXPLORER AUDIT FAILED");
    process.exit(1);
  }
  console.log("EXPLORER AUDIT OK");
})().catch((error) => {
  console.error("EXPLORER AUDIT FAILED:", error.message);
  process.exit(1);
});
