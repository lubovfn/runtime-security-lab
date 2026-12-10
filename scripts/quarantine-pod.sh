#!/usr/bin/env bash

set -Eeuo pipefail

NAMESPACE="runtime-lab"
POD="${1:?Usage: quarantine-pod.sh POD_NAME}"

umask 077

cd "$(dirname "$0")/.."

STAMP=$(date -u +%Y%m%dT%H%M%SZ)

DIR="evidence/raw/incidents/${STAMP}"

mkdir -p "$DIR"

echo "[INFO] Checking target pod"

kubectl get pod "$POD" \
    -n "$NAMESPACE"

kubectl get networkpolicy \
    runtime-pod-quarantine \
    -n "$NAMESPACE" >/dev/null

echo "[INFO] Capturing pod identity"

kubectl get pod "$POD" \
    -n "$NAMESPACE" \
    -o json > "$DIR/pod.json"

echo "[INFO] Applying network quarantine"

kubectl label pod "$POD" \
    -n "$NAMESPACE" \
    security.runtime/quarantine=enabled \
    --overwrite

echo "[INFO] Collecting incident evidence"

kubectl get pod "$POD" \
    -n "$NAMESPACE" \
    -o yaml > "$DIR/quarantined-pod.yaml"

kubectl get networkpolicy \
    -n "$NAMESPACE" \
    -o yaml > "$DIR/network-policies.yaml"

kubectl logs "$POD" \
    -n "$NAMESPACE" \
    --all-containers=true \
    --tail=500 \
    > "$DIR/container-logs.txt" 2>&1 || true

echo "[OK] Quarantine label applied"

echo "[INFO] Verify actual network isolation"

echo "[INFO] Evidence: $DIR"
