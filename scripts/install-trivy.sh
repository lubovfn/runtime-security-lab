#!/usr/bin/env bash

set -Eeuo pipefail

if command -v trivy >/dev/null 2>&1; then
    trivy --version
    exit 0
fi

apt-get update

apt-get install -y \
    wget \
    gnupg \
    apt-transport-https \
    ca-certificates

wget -qO - \
    https://aquasecurity.github.io/trivy-repo/deb/public.key |
gpg --dearmor --yes \
    -o /usr/share/keyrings/trivy.gpg

echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
    > /etc/apt/sources.list.d/trivy.list

apt-get update
apt-get install -y trivy

trivy --version
trivy image --download-db-only
