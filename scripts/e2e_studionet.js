#!/usr/bin/env node
/**
 * End-to-end run of DependencyGate on GenLayer Studio Network.
 *
 *   node scripts/e2e_studionet.js <contract address>
 *
 * The run is deliberately sequential: the Studio RPC is shared and rate
 * limited, so every write is quoted, sent, waited to FINALIZED and then read
 * back before the next one starts. The two scans are real consensus rounds
 * against the live npm registry:
 *
 *   lodash  -> MIT        -> clean, project becomes clear
 *   rxjs    -> Apache-2.0 -> blocked by an allowlist of [MIT], clear ends
 */
const fs = require("fs");
const path = require("path");
const {
  createClient,
  createAccount,
  generatePrivateKey,
} = require("genlayer-js");
const { studionet } = require("genlayer-js/chains");
const FEE_PROFILE = require("../fee-profile.json");

const ADDRESS = process.argv[2];
if (!ADDRESS || !/^0x[0-9a-fA-F]{40}$/.test(ADDRESS)) {
  console.error("usage: node scripts/e2e_studionet.js <0x contract address>");
  process.exit(1);
}

const ROOT = path.resolve(__dirname, "..");
const KEYFILE = path.join(__dirname, ".dependencygate-keys.json");
const EVIDENCE = path.join(ROOT, "evidence", "e2e.json");
const RUN = Date.now().toString(36);

function feeParams(functionName) {
  const row = (FEE_PROFILE.methods && FEE_PROFILE.methods[functionName]) || FEE_PROFILE.deploy;
  return {
    leaderTimeunitsAllocation: BigInt(row.leaderTimeunitsAllocation),
    validatorTimeunitsAllocation: BigInt(row.validatorTimeunitsAllocation),
    executionBudgetPerRound: BigInt(row.executionBudgetPerRound),
    totalMessageFees: BigInt(row.totalMessageFees || "0"),
    appealRounds: 0n,
    rotations: [0n],
  };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function retryAfterMs(message) {
  const match = String(message || "").match(/retry[_-]?after[^0-9]*(\d+)/i);
  if (match) return Math.min(60, Math.max(10, Number(match[1]))) * 1000;
  return 15000;
}

async function withRetry(fn, label) {
  let last;
  for (let attempt = 0; attempt < 8; attempt++) {
    try {
      return await fn();
    } catch (error) {
      last = error;
      const message = String((error && error.message) || error);
      const transport =
        /DOCTYPE|fetch failed|ECONNRESET|ETIMEDOUT|timeout|temporarily unavailable|not available|502|503|504|rate limit|-32029/i.test(
          message
        );
      if (!transport) throw error;
      const wait = retryAfterMs(message);
      console.log(
        `  ${label}: transport hiccup, retry ${attempt + 1}/8 in ${Math.round(wait / 1000)}s`
      );
      await sleep(wait);
    }
  }
  throw last;
}

function leader(receipt) {
  const receipts =
    (receipt && receipt.consensus_data && receipt.consensus_data.leader_receipt) || [];
  return Array.isArray(receipts) ? receipts[0] : receipts;
}

function assertFinalized(receipt, label) {
  const status = String(receipt.status_name || receipt.status || "").toUpperCase();
  if (status !== "FINALIZED" && receipt.status !== 7) {
    throw new Error(`${label}: receipt is not FINALIZED (${status || receipt.status})`);
  }
  const first = leader(receipt) || {};
  const result = String(first.execution_result || "").toUpperCase();
  if (result === "ERROR") {
    throw new Error(
      `${label} reverted on chain:\n${JSON.stringify(
        first.genvm_result || first.result || receipt,
        null,
        2
      ).slice(0, 3000)}`
    );
  }
  return result || "(none)";
}

function readJsonFile(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

(async () => {
  const keyring = readJsonFile(KEYFILE);
  const account = createAccount(keyring.owner || keyring.deployer);
  const client = createClient({ chain: studionet, account });
  const reader = createClient({
    chain: studionet,
    account: createAccount(generatePrivateKey()),
  });

  async function read(functionName, args = []) {
    return withRetry(
      () => reader.readContract({ address: ADDRESS, functionName, args }),
      `read ${functionName}`
    );
  }

  async function write(functionName, args, label) {
    const estimate = await withRetry(
      () => client.estimateTransactionFees(feeParams(functionName)),
      `${label} fee estimate`
    );
    const fees = { distribution: estimate.distribution, feeValue: estimate.feeValue };
    console.log(`\n[write] ${label}`);
    console.log(`  fee ${String(estimate.feeValue)}`);
    const hash = await withRetry(
      () => client.writeContract({ address: ADDRESS, functionName, args, value: 0n, fees }),
      label
    );
    console.log(`  tx ${hash}`);
    const receipt = await withRetry(
      () =>
        client.waitForTransactionReceipt({
          hash,
          status: "FINALIZED",
          retries: 300,
          interval: 3000,
        }),
      `${label} receipt`
    );
    const result = assertFinalized(receipt, label);
    console.log(`  FINALIZED, leader ${result}`);
    return {
      hash,
      status: receipt.status_name || String(receipt.status),
      result,
      explorer: `https://explorer-studio.genlayer.com/tx/${hash}`,
    };
  }

  console.log("contract", ADDRESS);
  console.log("owner   ", account.address);
  console.log("run     ", RUN);

  // Verify the live registry values the e2e depends on before spending a
  // consensus round on them.
  for (const pkg of ["lodash", "rxjs"]) {
    const response = await fetch(`https://registry.npmjs.org/${pkg}/latest`);
    if (!response.ok) throw new Error(`npm registry ${pkg}: HTTP ${response.status}`);
    const meta = await response.json();
    console.log(`registry ${pkg}@${meta.version} license=${JSON.stringify(meta.license)}`);
    if (pkg === "lodash" && meta.license !== "MIT") {
      throw new Error(`lodash license changed to ${meta.license}`);
    }
    if (pkg === "rxjs" && meta.license !== "Apache-2.0") {
      throw new Error(`rxjs license changed to ${meta.license}`);
    }
  }

  const before = await read("stats");
  console.log("stats before", JSON.stringify(before));
  const projectId = String(Number(before.projects) + 1);

  const registerTx = await write(
    "register_project",
    ["DependencyGate e2e " + RUN, "MIT", '["MIT"]', "[]"],
    "register_project"
  );
  const project = await read("get_project", [projectId]);
  console.log("  project", JSON.stringify(project));
  if (project.owner.toLowerCase() !== account.address.toLowerCase()) {
    throw new Error("project owner does not match the signing account");
  }
  if (!Array.isArray(project.allowed) || project.allowed.join(",") !== "MIT") {
    throw new Error("project allowlist did not persist");
  }

  const cleanScanId = `lodash-clean-${RUN}`;
  const cleanStartTx = await write(
    "start_scan",
    [projectId, cleanScanId, JSON.stringify([{ name: "lodash" }])],
    `start_scan ${cleanScanId}`
  );
  const cleanPending = await read("get_scan", [cleanScanId]);
  console.log("  clean scan before round", cleanPending.status);
  if (cleanPending.status !== "pending") throw new Error("clean scan is not pending");
  if (cleanPending.findings.length !== 0) throw new Error("pending scan already has findings");

  const cleanRunTx = await write("run_scan", [cleanScanId], `run_scan ${cleanScanId}`);
  const cleanScan = await read("get_scan", [cleanScanId]);
  const cleanFindings = await read("findings_of", [cleanScanId]);
  const clearAfterClean = await read("is_clear", [projectId]);
  console.log("  clean scan", JSON.stringify(cleanScan));
  console.log("  clean findings", JSON.stringify(cleanFindings));
  console.log("  is_clear after clean", clearAfterClean);
  if (cleanScan.status !== "clean") throw new Error(`expected clean, got ${cleanScan.status}`);
  if (!cleanFindings.length || cleanFindings[0].license !== "MIT") {
    throw new Error("lodash finding does not carry MIT");
  }
  if (cleanFindings[0].status !== "clean") throw new Error("lodash finding is not clean");
  if (clearAfterClean !== true) throw new Error("a clean scan did not make the project clear");

  const blockedScanId = `rxjs-blocked-${RUN}`;
  const blockedStartTx = await write(
    "start_scan",
    [projectId, blockedScanId, JSON.stringify([{ name: "rxjs" }])],
    `start_scan ${blockedScanId}`
  );
  const blockedPending = await read("get_scan", [blockedScanId]);
  console.log("  blocked scan before round", blockedPending.status);
  if (blockedPending.status !== "pending") throw new Error("blocked scan is not pending");

  const blockedRunTx = await write("run_scan", [blockedScanId], `run_scan ${blockedScanId}`);
  const blockedScan = await read("get_scan", [blockedScanId]);
  const blockedFindings = await read("findings_of", [blockedScanId]);
  const clearAfterBlocked = await read("is_clear", [projectId]);
  console.log("  blocked scan", JSON.stringify(blockedScan));
  console.log("  blocked findings", JSON.stringify(blockedFindings));
  console.log("  is_clear after blocked", clearAfterBlocked);
  if (blockedScan.status !== "blocked") {
    throw new Error(`expected blocked, got ${blockedScan.status}`);
  }
  if (!blockedFindings.length || blockedFindings[0].license !== "APACHE-2.0") {
    throw new Error("rxjs finding does not carry APACHE-2.0");
  }
  if (blockedFindings[0].status !== "blocked") {
    throw new Error("rxjs finding is not blocked");
  }
  if (!/allowlist/i.test(blockedFindings[0].reason)) {
    throw new Error(`unexpected blocked reason: ${blockedFindings[0].reason}`);
  }
  if (clearAfterBlocked !== false) {
    throw new Error("a blocked scan did not end project clearance");
  }

  const after = await read("stats");
  const finalProject = await read("get_project", [projectId]);
  console.log("stats after", JSON.stringify(after));
  console.log("final project", JSON.stringify(finalProject));

  const evidence = {
    contract: ADDRESS,
    owner: account.address,
    run: RUN,
    network: studionet.name,
    chainId: studionet.id,
    registeredAt: new Date().toISOString(),
    project: finalProject,
    clean: {
      scanId: cleanScanId,
      startTx: cleanStartTx.hash,
      runTx: cleanRunTx.hash,
      scan: cleanScan,
      findings: cleanFindings,
      isClearAfter: clearAfterClean,
    },
    blocked: {
      scanId: blockedScanId,
      startTx: blockedStartTx.hash,
      runTx: blockedRunTx.hash,
      scan: blockedScan,
      findings: blockedFindings,
      isClearAfter: clearAfterBlocked,
    },
    transactions: {
      registerProject: registerTx.hash,
      startCleanScan: cleanStartTx.hash,
      runCleanScan: cleanRunTx.hash,
      startBlockedScan: blockedStartTx.hash,
      runBlockedScan: blockedRunTx.hash,
    },
    statsBefore: before,
    statsAfter: after,
  };
  fs.mkdirSync(path.dirname(EVIDENCE), { recursive: true });
  fs.writeFileSync(EVIDENCE, JSON.stringify(evidence, null, 2));
  console.log("\nE2E PASSED");
  console.log("evidence", EVIDENCE);
  for (const [name, hash] of Object.entries(evidence.transactions)) {
    console.log(`${name} https://explorer-studio.genlayer.com/tx/${hash}`);
  }
})().catch((error) => {
  console.error("E2E FAILED:", error.message);
  if (error.cause) console.error(String(error.cause).slice(0, 2000));
  process.exit(1);
});
