# Agent Spend Guard — T3N deploy preparation

Prepared locally on 2026-12-01 WIT. No Terminal 3 account was created, no
credits were claimed, and nothing was registered or submitted.

## Contract build

- Target: `wasm32-wasip2`
- Artifact: `contract/target/wasm32-wasip2/release/agent_spend_guard.wasm`
- Size: 98,291 bytes
- SHA-256: `1e14cf3c3f833fc8ac2c427efb8155d61a4b893bb61859bde0ceece876fe8e9c`
- Host WIT vendored from the official `agent-vault-starter` reference for
  Trinity `testnet-v1.0.12`: `host:interfaces@2.4.0`, `host:tenant@2.0.0`.
- Component imports verified in the built artifact:
  `host:tenant/tenant-context@2.0.0`, `host:interfaces/logging@2.4.0`,
  `host:interfaces/kv-store@2.4.0`.
- Component export verified in the built artifact:
  `z:agent-spend-guard/contracts@0.1.0` with `store`, `check`, and `forget`.
- Rust tests: 19/19 passed.

## SDK verification

Installed and type-checked against `@terminal3/t3n-sdk` 5.44.1.

- Session: `setEnvironment` → `loadWasmComponent` →
  `resolveTrustAnchor` → `new T3nClient` → `handshake` →
  `authenticate(createEthAuthInput(address))`.
- Tenant DID: read from the returned `Did.value`; never configured.
- Tenant client: `new TenantClient({ t3n, baseUrl: getNodeUrl(), tenantDid })`.
- Registration: `tenant.contracts.register({ tail, version, wasm })`
  returns `{ name, contract_id }`.
- Map creation: `tenant.maps.create({ tail: "vault", visibility: "private",
  writers: { only: [contractId] }, readers: { only: [contractId] } })`.
- Execution: `tenant.contracts.execute(tail, { version, functionName, input })`.
  The previous adapter payload (`contract_id` as the tail plus
  `function_name`, with no contract version) was replaced.
- TypeScript: `npm run typecheck` passed; e2e tests passed 2/2.

## Deploy script

- Script: `client/src/deploy.ts`
- Dry run: `cd client && node src/deploy.ts --dry-run`
- Live run: `cd client && node src/deploy.ts` with `T3N_API_KEY` injected
  through secure storage as an environment variable.
- Defaults: environment `testnet`, contract tail `spend-guard`, version
  `0.1.0`, map tail `vault`.
- Live sequence: authenticate → register contract → create/update the
  private `z:<tid>:vault` map ACL for the returned `contract_id` → store a
  test policy → allow check → deny check → forget cleanup.

## Credential input needed

Exactly one secret input is needed: `T3N_API_KEY`, the API key shown once on
the Terminal 3 claim page, supplied through secure storage as an
environment variable. The corresponding DID must have test credits for
registration, map creation, and live-check calls. No DID, organisation DID,
agent DID, or agent API key is needed for this deploy/live self-check path.
