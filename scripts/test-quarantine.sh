#!/usr/bin/env bash

set -Eeuo pipefail

NS="runtime-lab"
CLIENT="runtime-test"
SERVER="network-test"

IP=$(kubectl get pod "$SERVER" -n "$NS" \
    -o jsonpath='{.status.podIP}')

if [[ -z "$IP" ]]; then
    echo "[ERROR] Test server IP unavailable"
    exit 1
fi

connect_test() {
    kubectl exec -n "$NS" "$CLIENT" \
        -- python3 -c '
import socket
import sys

with socket.create_connection(
    (sys.argv[1], 8080),
    timeout=5
):
    print("Connection successful")
' "$IP"
}

release() {
    kubectl label pod "$CLIENT" \
        -n "$NS" \
        security.runtime/quarantine- \
        >/dev/null 2>&1 || true
}

trap release EXIT

kubectl get networkpolicy runtime-pod-quarantine \
    -n "$NS" >/dev/null

release

echo "[1/3] Baseline connectivity"

sleep 5

connect_test

echo "[PASS] Connection available"

echo "[2/3] Applying quarantine"

kubectl label pod "$CLIENT" \
    -n "$NS" \
    security.runtime/quarantine=enabled \
    --overwrite

sleep 10

if connect_test; then
    echo "[FAIL] Connection still available"
    exit 1
else
    echo "[INFO] Checking client health"
    kubectl exec -n "$NS" "$CLIENT" -- true
    echo "[PASS] Test connection blocked"
fi

echo "[3/3] Releasing quarantine"

release

sleep 10

connect_test

echo "[PASS] Connection restored"

echo "[OK] Pod quarantine test completed"
