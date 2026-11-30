// Shared T3N session setup for the production adapter and deploy script.
// Verified against @terminal3/t3n-sdk 5.44.1 types: setEnvironment ->
// loadWasmComponent -> T3nClient -> handshake -> authenticate (returns Did)
// -> TenantClient({ t3n, baseUrl, tenantDid }).

import type { T3nClient, TenantClient } from "@terminal3/t3n-sdk";

export type T3nEnvironment = "sandbox" | "testnet" | "production";

export interface T3nSession {
  t3n: T3nClient;
  tenant: TenantClient;
  tenantDid: string;
}

export function requireApiKey(): string {
  const apiKey = process.env.T3N_API_KEY;
  if (!apiKey) {
    throw new Error(
      "T3N_API_KEY is not set. Inject the Terminal 3 claim-page API key through secure storage as the T3N_API_KEY environment variable; do not write it to a file.",
    );
  }
  return apiKey;
}

export async function connectT3nSession(
  environment: T3nEnvironment = "testnet",
): Promise<T3nSession> {
  const apiKey = requireApiKey();
  const sdk = await import("@terminal3/t3n-sdk");

  sdk.setEnvironment(environment);
  const wasmComponent = await sdk.loadWasmComponent();
  const address = sdk.eth_get_address(apiKey);
  const t3n = new sdk.T3nClient({
    trustAnchor: await sdk.resolveTrustAnchor(environment),
    wasmComponent,
    handlers: { EthSign: sdk.metamask_sign(address, undefined, apiKey) },
  });

  await t3n.handshake();
  const did = await t3n.authenticate(sdk.createEthAuthInput(address));
  const tenantDid = did.value;

  const tenant = new sdk.TenantClient({
    t3n,
    baseUrl: sdk.getNodeUrl(),
    tenantDid,
  });
  await tenant.tenant.me();

  return { t3n, tenant, tenantDid };
}

/** Tenant contract execution may return an object or a JSON string. */
export function decodeContractResponse<T>(value: unknown): T {
  if (typeof value === "string") {
    return JSON.parse(value) as T;
  }
  return value as T;
}
