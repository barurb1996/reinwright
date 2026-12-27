#!/usr/bin/env bash
set -euo pipefail

mkdir -p .reinwright-mobile-report

APPIUM_PID=""
cleanup() {
  if [ -n "${APPIUM_PID}" ] && kill -0 "${APPIUM_PID}" 2>/dev/null; then
    echo "Stopping Appium server (PID ${APPIUM_PID})..."
    kill "${APPIUM_PID}" 2>/dev/null || true
    wait "${APPIUM_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

appium --address 127.0.0.1 --port 4723 --log-level info \
  > .reinwright-mobile-report/appium.log 2>&1 &
APPIUM_PID=$!

echo "Waiting for Appium 2 readiness at http://127.0.0.1:4723/status..."
ready=0
for _ in $(seq 1 60); do
  if ! kill -0 "${APPIUM_PID}" 2>/dev/null; then
    echo "::error::Appium process exited prematurely."
    tail -n 100 .reinwright-mobile-report/appium.log || true
    exit 1
  fi
  if curl -fsS http://127.0.0.1:4723/status >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done

if [ "${ready}" -ne 1 ]; then
  echo "::error::Timed out waiting for Appium 2 server readiness."
  tail -n 100 .reinwright-mobile-report/appium.log || true
  exit 1
fi

APP_PATH="${REINWRIGHT_APP:-${RUNNER_TEMP:-/tmp}/ApiDemos-debug.apk}"

REINWRIGHT_RUN_EMULATOR_E2E=1 \
REINWRIGHT_APP="${APP_PATH}" \
REINWRIGHT_APPIUM_URL="${REINWRIGHT_APPIUM_URL:-http://127.0.0.1:4723}" \
pytest --rootdir=packages/reinwright-mobile \
  packages/reinwright-mobile/tests/emulator_e2e \
  -m emulator -v \
  --reinwright-report-dir=.reinwright-mobile-report \
  --reinwright-sarif=.reinwright-mobile-report/results.sarif
