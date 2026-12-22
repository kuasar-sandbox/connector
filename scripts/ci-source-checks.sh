#!/usr/bin/env bash
# Required source checks run outside the prepared artifact E2E workspace.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
echo "==> connector source/helper regressions"
bash scripts/test-notify-helpers.sh
python3 -B scripts/test-provision-assertions.py
python3 -B scripts/test-vpp-runtime.py
python3 -B scripts/test-management-ready.py
python3 -B scripts/test-egress-wire.py
python3 -B scripts/test-tap-receivers.py
python3 -B scripts/test-geneve-readiness.py
make -C native-deps test

echo "==> connector explicitly marked shared-memory race cases"
python3 -B "${KUASAR_RACE_CASE_RUNNER:-../kuasar-sandbox/ci/integration/race_cases.py}"

echo "==> connector real BPF and native stream functional regressions"
CGO_ENABLED=1 go test -tags=integration -count=1 -v \
    -exec 'sudo -n env REQUIRE_CONNECTOR_STATS=1' \
    -run 'TestNativeStatsReal|TestVerifyCurrentSwitchWithRealPinnedMaps|TestProvisionReverseIndexRetry|TestSharedWorkerLifecycle' ./pkg/vswitch
CGO_ENABLED=1 go test -tags=integration -count=1 -v \
    -exec 'sudo -n env REQUIRE_CONNECTOR_BPF=1' ./pkg/internal/bpf ./pkg/internal/uplink
CGO_ENABLED=1 go test -tags=integration -count=1 -v \
    -exec 'sudo -n env REQUIRE_CONNECTOR_EGRESS=1' -run TestLocalLink ./pkg/egress
CGO_ENABLED=0 go vet ./...
