#!/usr/bin/env bash
# One-command acceptance for the audit webhook backpressure validator.
# Runs the zero-dependency unittest suite, deterministic chaos replay and
# the SLO/memory benchmark, writing machine-readable reports to artifacts/.
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python3}"

echo "==> unit/acceptance tests"
"$PYTHON" -m unittest discover -s tests -v

echo "==> deterministic chaos acceptance"
"$PYTHON" -m audit_webhook_guard chaos --out artifacts/chaos-report.json

echo "==> SLO and memory benchmark"
"$PYTHON" -m audit_webhook_guard benchmark \
  --reads-baseline 4000 \
  --reads-incident 12000 \
  --writes 120 \
  --workers 16 \
  --out artifacts/slo-report.json

echo "==> all validation steps passed"
