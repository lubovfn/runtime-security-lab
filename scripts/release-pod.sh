#!/usr/bin/env bash

set -Eeuo pipefail

POD="${1:?Usage: release-pod.sh POD_NAME}"

kubectl label pod "$POD" \
    -n runtime-lab \
    security.runtime/quarantine-

echo "[OK] Quarantine label removed: $POD"
