#!/usr/bin/env bash
# Render the Helm chart with valid values and check that values.schema.json
# and the chart's own guards reject invalid ones.
set -euo pipefail

CHART="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/helm/kubeuser"
failures=0

pass() { echo "ok   - $*"; }
fail() { echo "FAIL - $*"; failures=$((failures + 1)); }

render() {
  helm template kubeuser "$CHART" --namespace kubeuser "$@"
}

expect_ok() {
  local name="$1"; shift
  local out
  if out=$(render "$@" 2>&1 >/dev/null); then
    pass "$name"
  else
    fail "$name: expected render to succeed"
    echo "$out" | sed 's/^/       /'
  fi
}

# expect_reject <name> <substring the error must contain> <helm args...>
expect_reject() {
  local name="$1" want="$2"; shift 2
  local out
  if out=$(render "$@" 2>&1 >/dev/null); then
    fail "$name: expected render to be rejected, but it succeeded"
  elif [[ "$out" != *"$want"* ]]; then
    fail "$name: rejected, but the error does not mention \"$want\""
    echo "$out" | sed 's/^/       /'
  else
    pass "$name"
  fi
}

helm lint "$CHART" >/dev/null && pass "helm lint" || fail "helm lint"
helm lint "$CHART" -f "$CHART/values-example.yaml" >/dev/null \
  && pass "helm lint values-example.yaml" || fail "helm lint values-example.yaml"

# Valid values must keep rendering.
expect_ok "default values"
expect_ok "values-example.yaml" -f "$CHART/values-example.yaml"
expect_ok "metrics with ServiceMonitor" \
  --set metrics.enabled=true --set metrics.certManager.enabled=true \
  --set metrics.serviceMonitor.enabled=true
expect_ok "webhook disabled" --set webhook.enabled=false
expect_ok "PDB percentage" --set podDisruptionBudget.minAvailable=50%
expect_ok "extra env var" --set env.LOG_FORMAT=json
expect_ok "Kubernetes fields pass through" \
  --set podSecurityContext.fsGroup=2000 \
  --set resources.limits.ephemeral-storage=1Gi \
  --set livenessProbe.timeoutSeconds=5 \
  --set nodeSelector.kubernetes\\.io/os=linux

# Invalid values must fail at render time with a message naming the key.
expect_reject "misspelled top-level key" "replicaCounts" --set replicaCounts=3
expect_reject "wrong type for replicaCount" "replicaCount" --set-string replicaCount=two
expect_reject "misspelled image key" "imageTag" --set image.imageTag=v1
expect_reject "invalid image.pullPolicy" "pullPolicy" --set image.pullPolicy=Sometimes
expect_reject "invalid mutating failurePolicy" "failurePolicy" \
  --set webhook.mutating.failurePolicy=Maybe
expect_reject "invalid webhook.service.type" "type" --set webhook.service.type=Internal
expect_reject "misspelled metrics key" "enable" --set metrics.enable=true
expect_reject "legacy webhook.failurePolicy" "webhook.failurePolicy was removed" \
  --set webhook.failurePolicy=Fail
expect_reject "grace period too short" "terminationGracePeriodSeconds" \
  --set terminationGracePeriodSeconds=30

if (( failures > 0 )); then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all chart checks passed"
