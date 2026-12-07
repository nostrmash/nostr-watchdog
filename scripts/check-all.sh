#!/bin/sh
# Runs the checks CI runs, across the main workspace, the Marmot Worker
# workspace and the native Marmot helper, and prints one summary.
#
#   sh scripts/check-all.sh                 format, lint, tests, dependency policy
#   sh scripts/check-all.sh --integration   also the two workerd suites (slow)
#   sh scripts/check-all.sh --strict        a skipped step fails the run
#
# A step is skipped when its tool is missing: cargo-deny, cargo-audit, pnpm,
# or the Odin compiler (ODIN) that the native Marmot helper needs. The Docker
# image tests are not run here.
set -u
cd "$(dirname "$0")/.."

integration=0
strict=0
for arg in "$@"; do
  case "$arg" in
    --integration) integration=1 ;;
    --strict) strict=1 ;;
    -h | --help)
      sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

passed=0
failed=""
skipped=""

step() {
  name=$1
  shift
  printf '\n==> %s\n' "$name"
  if "$@"; then
    passed=$((passed + 1))
  else
    failed="$failed
  $name"
  fi
}

skip() {
  printf '\n==> %s\n    skipped: %s\n' "$1" "$2"
  skipped="$skipped
  $1 ($2)"
}

has() {
  command -v "$1" >/dev/null 2>&1
}

has_cargo() {
  cargo "$1" --version >/dev/null 2>&1
}

marmot_worker=crates/watchdog-marmot-worker/Cargo.toml
marmot_helper=crates/watchdog-marmot/Cargo.toml

# The two Marmot workspaces are not rustfmt-formatted, and CI does not run
# clippy on them, so format and lint cover the main workspace only.
step "main: format" cargo fmt --all -- --check
step "main: clippy" cargo clippy --locked --workspace --all-targets -- -D warnings
step "main: clippy, Worker for wasm32" \
  cargo clippy --locked -p watchdog-worker --target wasm32-unknown-unknown -- -D warnings
step "main: tests" cargo test --locked --workspace
step "main: store tests with SQLite" cargo test --locked -p watchdog-store --features sqlite --lib

step "Marmot Worker: tests" cargo test --locked --manifest-path "$marmot_worker" --workspace --lib
step "Marmot Worker: two-member exchange" \
  cargo test --locked --manifest-path "$marmot_worker" -p marmot-worker-interop --test two_member
step "Marmot Worker: check for wasm32" \
  cargo check --locked --manifest-path crates/watchdog-marmot-worker/worker/Cargo.toml --target wasm32-unknown-unknown

if [ -n "${ODIN:-}" ] && [ -x "$ODIN" ]; then
  step "Marmot helper: build" cargo build --locked --manifest-path "$marmot_helper"
  step "Marmot helper: tests" cargo test --locked --manifest-path "$marmot_helper" --lib
else
  skip "Marmot helper: build and tests" "set ODIN to the Odin dev-2026-10 compiler"
fi

if has_cargo deny; then
  step "main: dependency policy" cargo deny --locked check
  step "Marmot Worker: dependency policy" \
    cargo deny --locked --manifest-path "$marmot_worker" --config deny.toml check
  step "Marmot helper: dependency policy" \
    cargo deny --locked --manifest-path "$marmot_helper" --config deny.toml check
else
  skip "dependency policy" "cargo install cargo-deny --version 0.22.1 --locked"
fi

if has_cargo audit; then
  step "main: known vulnerabilities" cargo audit
  step "Marmot Worker: known vulnerabilities" cargo audit --file crates/watchdog-marmot-worker/Cargo.lock
  step "Marmot helper: known vulnerabilities" cargo audit --file crates/watchdog-marmot/Cargo.lock
else
  skip "known vulnerabilities" "cargo install cargo-audit --version 0.23.0 --locked"
fi

if has pnpm && [ -d node_modules ]; then
  step "tools: format" pnpm --silent format:check
  step "tools: lint" pnpm --silent lint
  step "tools: typecheck" pnpm --silent typecheck
  step "tools: tests" pnpm --silent test:tools
else
  skip "tools: format, lint, typecheck and tests" "run pnpm install --frozen-lockfile"
fi

if [ "$integration" = 1 ]; then
  if has worker-build; then
    step "workerd: scheduled suite" sh tests/runtime/worker-scheduled.sh
    if [ -x crates/watchdog-marmot-worker/worker/node_modules/.bin/wrangler ]; then
      step "workerd: build both production bundles" sh scripts/build-production-workers.sh
      step "workerd: Marmot conversation" \
        cargo test --locked --manifest-path "$marmot_worker" -p marmot-worker-interop \
        --test workerd_conversation -- --ignored --test-threads=1 --skip public
    else
      skip "workerd: Marmot conversation" "run npm ci --prefix crates/watchdog-marmot-worker/worker"
    fi
  else
    skip "workerd suites" "cargo install worker-build --version 0.9.0 --locked"
  fi
fi

printf '\n%s passed' "$passed"
if [ -n "$skipped" ]; then
  printf '\nskipped:%s' "$skipped"
fi
if [ -n "$failed" ]; then
  printf '\nfailed:%s\n' "$failed"
  exit 1
fi
if [ -n "$skipped" ] && [ "$strict" = 1 ]; then
  printf '\nfailing because --strict was given and steps were skipped\n'
  exit 1
fi
printf '\n'
