// Deploy Agent Spend Guard to T3N and run a live self-check.
//
// Credential input: T3N_API_KEY only, injected through secure storage as an
// environment variable. The tenant DID is read from authenticate()'s Did
// result; it is never configured or derived here. Test credits on that DID
// pay for registration, map creation, and the live check calls.
//
// Usage:
//   node src/deploy.ts --dry-run   # local WASM/hash/plan check, no network
//   T3N_API_KEY=... node src/deploy.ts
//
// Optional env: T3N_ENVIRONMENT (testnet|production|sandbox),
// CONTRACT_TAIL (default spend-guard), CONTRACT_VERSION (default 0.1.0),
// WASM_PATH (default ../contract/target/wasm32-wasip2/release/agent_spend_guard.wasm).

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type { Decision } from "./types.ts";
import {
  connectT3nSession,
  decodeContractResponse,
  requireApiKey,
  type T3nEnvironment,
} from "./t3n-session.ts";

const here = dirname(fileURLToPath(import.meta.url));
const dryRun = process.argv.includes("--dry-run");
const environment = (process.env.T3N_ENVIRONMENT ?? "testnet") as T3nEnvironment;
const contractTail = process.env.CONTRACT_TAIL ?? "spend-guard";
const contractVersion = process.env.CONTRACT_VERSION ?? "0.1.0";
const wasmPath = resolve(
  process.env.WASM_PATH ??
    resolve(here, "../../contract/target/wasm32-wasip2/release/agent_spend_guard.wasm"),
);

function isAlreadyRegistered(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /already registered|not higher than current version|version .* is already/i.test(message);
}

function isMapAlreadyExists(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /map already exists|already exists/i.test(message);
}

async function main(): Promise<void> {
  const wasm = await readFile(wasmPath);
  const sha256 = createHash("sha256").update(wasm).digest("hex");
  console.log(`WASM: ${wasmPath}`);
  console.log(`WASM bytes: ${wasm.byteLength}`);
  console.log(`WASM sha256: ${sha256}`);
  console.log(`Plan: register tail=${contractTail} version=${contractVersion}, create private vault map, run store/check/forget live check.`);

  if (dryRun) {
    console.log("Dry run only: no credential read, no network call, no registration.");
    return;
  }

  requireApiKey();
  const { tenant, tenantDid } = await connectT3nSession(environment);
  console.log(`Authenticated tenant: ${tenantDid}`);

  let contractId: number | null = null;
  let contractName = tenant.canonicalName(contractTail);
  try {
    const registered = await tenant.contracts.register({
      tail: contractTail,
      version: contractVersion,
      wasm: new Uint8Array(wasm),
    });
    contractName = registered.name;
    contractId = registered.contract_id;
    console.log(`Registered: ${contractName} contract_id=${contractId}`);
  } catch (error) {
    if (!isAlreadyRegistered(error)) throw error;
    console.log(`Contract ${contractName}@${contractVersion} is already registered; continuing to map/live-check verification.`);
  }

  const mapName = tenant.canonicalName("vault");
  if (contractId !== null) {
    const acl = {
      visibility: "private",
      writers: { only: [contractId] },
      readers: { only: [contractId] },
    };
    try {
      await tenant.maps.create({ tail: "vault", ...acl });
      console.log(`Created map: ${mapName}`);
    } catch (error) {
      if (!isMapAlreadyExists(error)) throw error;
      await tenant.maps.update("vault", acl);
      console.log(`Updated existing map ACL: ${mapName}`);
    }
  } else {
    const status = await tenant.maps.getStatus("vault");
    if (status !== "active") {
      throw new Error(
        `Contract version ${contractVersion} is already registered but map ${mapName} is ${status}; bump CONTRACT_VERSION so registration returns a contract_id for the map ACL.`,
      );
    }
    console.log(`Map already active: ${mapName}`);
  }

  const execute = async <T>(functionName: string, input: Record<string, unknown>): Promise<T> =>
    decodeContractResponse<T>(
      await tenant.contracts.execute(contractTail, {
        version: contractVersion,
        functionName,
        input,
      }),
    );

  const stored = await execute<{ stored: boolean }>("store", {
    per_tx_cap_cents: 5000,
    daily_cap_cents: 12000,
    approval_threshold_cents: 4000,
    allowlist: ["coffee-shop"],
  });
  if (!stored.stored) throw new Error("live store did not confirm");

  const allow = await execute<Decision>("check", {
    amount_cents: 1200,
    counterparty: "coffee-shop",
  });
  const deny = await execute<Decision>("check", {
    amount_cents: 100,
    counterparty: "casino",
  });
  console.log(`Live check allow: ${JSON.stringify(allow)}`);
  console.log(`Live check deny: ${JSON.stringify(deny)}`);
  if (!allow.allowed || allow.reason !== "ALLOW") {
    throw new Error("live allow check failed");
  }
  if (deny.allowed || deny.reason !== "COUNTERPARTY_NOT_ALLOWED") {
    throw new Error("live deny check failed");
  }

  const forgotten = await execute<{ forgotten: boolean }>("forget", {});
  console.log(`Live cleanup forget: ${JSON.stringify(forgotten)}`);
  console.log("Deploy live check passed.");
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
