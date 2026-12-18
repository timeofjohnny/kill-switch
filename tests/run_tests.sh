#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_OUT="$(mktemp -d "${TMPDIR:-/tmp}/kill-switch-tests.XXXXXX")"
trap 'rm -rf "${TMP_OUT}"' EXIT

echo "==> [1/5] Compiling Swift UI app + IconRenderer (production check)"
swiftc -O -swift-version 5 \
  -framework AppKit -framework SwiftUI \
  "${REPO_ROOT}/macos/app/IconRenderer.swift" \
  "${REPO_ROOT}/macos/app/main.swift" \
  -o "${TMP_OUT}/VPNKillSwitch"

echo "==> [2/5] Running Swift app logic unit tests"
swiftc -O -swift-version 5 -DTESTING \
  -framework AppKit -framework SwiftUI \
  "${REPO_ROOT}/macos/app/IconRenderer.swift" \
  "${REPO_ROOT}/macos/app/main.swift" \
  "${REPO_ROOT}/tests/test_app_logic.swift" \
  -o "${TMP_OUT}/test_app_logic"
"${TMP_OUT}/test_app_logic"

echo "==> [3/5] Running vpn-ks CLI & pf anchor unit tests"
python3 "${REPO_ROOT}/tests/test_vpn_ks.py"

echo "==> [4/5] Compiling (-warnings-as-errors) & testing vpn-ks-dns bridge"
python3 "${REPO_ROOT}/tests/test_dns_bridge.py"

echo "==> [5/5] Secret scan (gitleaks)"
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source "${REPO_ROOT}" --no-banner
else
  echo "[skip] gitleaks not installed locally (enforced in GitHub Actions CI)"
fi

echo "[OK] All kill-switch tests passed!"
