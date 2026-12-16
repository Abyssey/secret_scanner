#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

LOCK_FILE="scripts/verify_100x.lock"
BASELINE_FILE="scripts/verify_100x_baseline.json"
HARNESS_FILE="tests/verify_100x_harness.rs"
GUARD_FILE="scripts/check_guardrails.py"

if [[ "${1:-}" == "--record-baseline" ]]; then
  echo "[Step 1] Verifying zero production edits in src/ and Cargo.toml before recording baseline..."
  if ! git diff --quiet HEAD -- src/ Cargo.toml; then
    echo "error: production code in src/ or Cargo.toml is modified; baseline must be recorded on clean HEAD." >&2
    exit 1
  fi

  echo "[Step 1a] Recording 240+ differential, property-based & concurrency equivalence oracle..."
  VERIFY_100X_MODE=record cargo test --release --locked --test verify_100x_harness verify_100x_equivalence_and_concurrency -- --nocapture

  echo "[Step 1b] Recording heavy-volume baseline telemetry (p50/p95/p99, RPS, peak RSS)..."
  VERIFY_100X_MODE=record cargo test --release --locked --test verify_100x_harness verify_100x_telemetry_bench -- --ignored --nocapture

  echo "[Step 1c] Writing immutable tamper-detection lock (${LOCK_FILE})..."
  sha256sum "${0#./}" "${HARNESS_FILE}" "${GUARD_FILE}" "${BASELINE_FILE}" > "${LOCK_FILE}"
  cat "${LOCK_FILE}"
  exit 0
fi

echo "[Gate 1/5] Checking test-tampering lock (${LOCK_FILE})..."
if [[ ! -f "${LOCK_FILE}" ]]; then
  echo "error: missing ${LOCK_FILE}; run ./scripts/verify_100x.sh --record-baseline first." >&2
  exit 1
fi
sha256sum -c "${LOCK_FILE}"

echo "[Gate 2/5] Running static architecture guardrails (zero comments + bottleneck bans)..."
python3 "${GUARD_FILE}"

echo "[Gate 3/5] Running Clippy perf/strict lints & architecture/security boundary tests..."
cargo clippy --all-targets --locked -- -D warnings -D clippy::perf
cargo test --locked --test architecture_boundaries --test security_audit -q

echo "[Gate 4/5] Running 240+ differential, property-based & concurrency equivalence tests..."
VERIFY_100X_MODE=verify cargo test --release --locked --test verify_100x_harness verify_100x_equivalence_and_concurrency -- --nocapture

echo "[Gate 5/5] Running full telemetry benchmark vs Baseline..."
VERIFY_100X_MODE=verify cargo test --release --locked --test verify_100x_harness verify_100x_telemetry_bench -- --ignored --nocapture
