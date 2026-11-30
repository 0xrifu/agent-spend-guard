#!/usr/bin/env bash
# Run every local test: Rust contract unit tests, WASI Preview 2 component
# build, TypeScript checks/e2e, deploy dry-run, demo, and web syntax.
set -euo pipefail
cd "$(dirname "$0")/.."

export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export PATH="$HOME/.rustup/toolchains/1.91-x86_64-unknown-linux-gnu/bin:$HOME/workspace/tools/rust/cargo/bin:$CARGO_HOME/bin:$PATH"

echo "== Rust contract tests =="
(cd contract && cargo test --offline)

echo "== WASM component build =="
(cd contract && cargo build --offline --release --target wasm32-wasip2)

echo "== TypeScript typecheck =="
if [ -x client/node_modules/.bin/tsc ]; then
  (cd client && npm run typecheck)
else
  echo "SKIP: run npm install in client/ to enable typecheck"
fi

echo "== TypeScript e2e =="
(cd client && node --test test/e2e.test.ts)

echo "== Deploy dry-run =="
(cd client && node src/deploy.ts --dry-run)

echo "== Demo run =="
(cd client && node src/demo.ts)

echo "== Web demo syntax =="
node --check web/app.js

echo "ALL GREEN"
