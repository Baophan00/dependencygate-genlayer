#!/usr/bin/env node
/**
 * Deploy DependencyGate to GenLayer Studio Network with genlayer-js 2.2.0.
 *
 *   node scripts/deploy_studionet.js
 *
 * The deploy receipt can exist even when the contract's __init__ failed, so the
 * script reads stats() back after FINALIZED as the real proof of deployment.
 * Every write carries an explicit fee estimate; a deploy without fees is not
 * attempted.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const {
  createClient,
  createAccount,
  generatePrivateKey,
} = require("genlayer-js");
const { studionet } = require("genlayer-js/chains");
const FEE_PROFILE = require("../fee-profile.json");

const ROOT = path.resolve(__dirname, "..");
const KEYFILE = path.join(__dirname, ".dependencygate-keys.json");
const EVIDENCE = path.join(ROOT, "evidence", "deploy.json");

function feeParams() {
  const row = FEE_PROFILE.deploy;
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

function keys() {
  if (fs.existsSync(KEYFILE)) {
    return JSON.parse(fs.readFileSync(KEYFILE, "utf8"));
  }
  const generated = {
    deployer: generatePrivateKey(),
    owner: generatePrivateKey(),
  };
  fs.writeFileSync(KEYFILE, JSON.stringify(generated, null, 2), { mode: 0o600 });
  fs.chmodSync(KEYFILE, 0o600);
  return generated;
}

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

function leaderResult(receipt) {
  const receipts =
    (receipt && receipt.consensus_data && receipt.consensus_data.leader_receipt) || [];
  const first = Array.isArray(receipts) ? receipts[0] : receipts;
  return String((first && first.execution_result) || "").toUpperCase();
}

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

(async () => {
  const keyring = keys();
  fs.chmodSync(KEYFILE, 0o600);
  const account = createAccount(keyring.deployer);
  const client = createClient({ chain: studionet, account });
  const contractPath = path.join(ROOT, "contracts/dependency_gate.py");
  const code = new Uint8Array(fs.readFileSync(contractPath));
  const codeSha = sha256(contractPath);

  console.log("deployer", account.address);
  console.log("network", studionet.name, studionet.id);
  console.log("source sha256", codeSha);

  await withRetry(() => client.initializeConsensusSmartContract(), "consensus");

  const estimate = await withRetry(
    () => client.estimateTransactionFees(feeParams()),
    "fee estimate"
  );
  console.log("fee estimate", String(estimate.feeValue));
  const fees = { distribution: estimate.distribution, feeValue: estimate.feeValue };

  const hash = await withRetry(
    () => client.deployContract({ code, args: [], fees }),
    "deploy"
  );
  console.log("deploy tx", hash);

  const receipt = await withRetry(
    () =>
      client.waitForTransactionReceipt({
        hash,
        status: "FINALIZED",
        retries: 300,
        interval: 3000,
      }),
    "receipt"
  );

  const result = leaderResult(receipt);
  console.log("leader execution_result", result || "(none)");
  console.log("status", receipt.status_name || receipt.status, "result", receipt.result_name || receipt.result);
  if (result === "ERROR") {
    const leader =
      (receipt.consensus_data && receipt.consensus_data.leader_receipt) || [];
    const first = Array.isArray(leader) ? leader[0] : leader;
    throw new Error(
      `deploy reverted: ${JSON.stringify(first && first.genvm_result).slice(0, 1200)}`
    );
  }

  const address =
    (receipt.data && receipt.data.contract_address) ||
    (receipt.data && receipt.data.contractAddress) ||
    (receipt.txDataDecoded && receipt.txDataDecoded.contractAddress) ||
    receipt.contract_address ||
    receipt.contractAddress;
  if (!address) {
    throw new Error(
      `no contract address in receipt: ${JSON.stringify(receipt).slice(0, 1500)}`
    );
  }
  console.log("contract", address);

  const stats = await withRetry(
    () => client.readContract({ address, functionName: "stats", args: [] }),
    "stats readback"
  );
  console.log("stats", JSON.stringify(stats));

  const evidence = {
    contract: address,
    deployTx: hash,
    deployer: account.address,
    network: studionet.name,
    chainId: studionet.id,
    leaderExecutionResult: result || null,
    sourceSha256: codeSha,
    stats,
    deployedAt: new Date().toISOString(),
    explorer: `https://explorer-studio.genlayer.com/address/${address}`,
    deployExplorer: `https://explorer-studio.genlayer.com/tx/${hash}`,
  };
  fs.mkdirSync(path.dirname(EVIDENCE), { recursive: true });
  fs.writeFileSync(EVIDENCE, JSON.stringify(evidence, null, 2));
  console.log("evidence", EVIDENCE);
  console.log(`next: node scripts/e2e_studionet.js ${address}`);
})().catch((error) => {
  console.error("DEPLOY FAILED:", error.message);
  if (error.cause) console.error(String(error.cause).slice(0, 1500));
  process.exit(1);
});
