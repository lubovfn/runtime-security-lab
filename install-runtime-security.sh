#!/usr/bin/env bash
# Standalone Ubuntu / K3s / Tetragon / Flux laboratory installer.
set +x
set -Eeuo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH
fail() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }
step() { printf '\n[INFO] %s\n' "$*"; }
[[ $EUID -eq 0 ]] || fail 'Run as root.'
: "${GITHUB_USER:?Set GITHUB_USER to the repository owner}"
: "${TETRAGON_VERSION:?Set TETRAGON_VERSION to the chart version from helm list on the original lab}"
GITHUB_REPO=${GITHUB_REPO:-runtime-security-lab}
GITHUB_PERSONAL=${GITHUB_PERSONAL:-true}
K3S_VERSION=${K3S_VERSION:-v1.37.3+k3s1}
FLUX_VERSION=${FLUX_VERSION:-2.10.2}
HELM_VERSION=${HELM_VERSION:-}
BRANCH=main
CLUSTER_PATH=clusters/lab
REPO_DIR=${REPO_DIR:-/opt/runtime-security-lab}
[[ $GITHUB_USER =~ ^[A-Za-z0-9-]+$ && $GITHUB_REPO =~ ^[A-Za-z0-9_.-]+$ ]] || fail 'Invalid GitHub owner or repository.'
[[ $GITHUB_PERSONAL == true || $GITHUB_PERSONAL == false ]] || fail 'GITHUB_PERSONAL must be true or false.'
source /etc/os-release
[[ ${ID:-} == ubuntu ]] || fail 'This script targets Ubuntu only.'
[[ -r /sys/kernel/btf/vmlinux ]] || fail 'Kernel BTF unavailable; use a compatible Ubuntu VM.'
[[ -d /run/systemd/system ]] || fail 'systemd is required.'
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"; unset GITHUB_TOKEN' EXIT
trap 'printf "[ERROR] Failed at line %s (exit %s)\n" "$LINENO" "$?" >&2' ERR
fetch() { curl --fail --silent --show-error --location --retry 3 --proto '=https' "$1" -o "$2"; }
step '1/8: Installing Ubuntu dependencies'
apt-get update
apt-get install -y ca-certificates curl git jq openssh-client openssl python3 util-linux
# bpftool is optional; do not make kernel-specific packages a hard dependency.
step '2/8: Checking out the existing GitHub repository'
REMOTE="git@github.com:${GITHUB_USER}/${GITHUB_REPO}.git"
if [[ ! -d "$REPO_DIR/.git" ]]; then
    git clone --branch "$BRANCH" "$REMOTE" "$REPO_DIR"
else
    [[ $(git -C "$REPO_DIR" remote get-url origin) == "$REMOTE" || $(git -C "$REPO_DIR" remote get-url origin) == "https://github.com/${GITHUB_USER}/${GITHUB_REPO}.git" ]] || fail 'Existing checkout points to another repository.'
    [[ $(git -C "$REPO_DIR" branch --show-current) == "$BRANCH" ]] || fail 'Checkout must be on main.'
    [[ -z $(git -C "$REPO_DIR" status --porcelain --untracked-files=no) ]] || fail 'Commit or stash tracked changes before running.'
    git -C "$REPO_DIR" pull --ff-only origin "$BRANCH"
fi
cd "$REPO_DIR"
for f in kustomization.yaml namespace.yaml policies/kustomization.yaml; do
    [[ -f "$CLUSTER_PATH/$f" ]] || fail "Repository missing $CLUSTER_PATH/$f"
done
step '3/8: Installing K3s if absent'
if systemctl cat k3s.service >/dev/null 2>&1; then
    systemctl start k3s
else
    [[ ! -e /etc/rancher/k3s/k3s.yaml ]] || fail 'Existing K3s configuration without service; inspect manually.'
    fetch https://get.k3s.io "$TMP/k3s.sh"
    INSTALL_K3S_VERSION="$K3S_VERSION" INSTALL_K3S_EXEC='server --disable traefik --disable servicelb' sh "$TMP/k3s.sh"
fi
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
[[ -r $KUBECONFIG ]] || fail 'K3s kubeconfig not found.'
for attempt in $(seq 1 60); do
    nodes=$(kubectl get nodes -o name 2>/dev/null || true)
    [[ -n $nodes ]] && break
    sleep 5
done
[[ -n ${nodes:-} ]] || fail 'Node did not register; inspect journalctl -u k3s.'
[[ $(kubectl get nodes -o json | jq '.items | length') -eq 1 ]] || fail 'Expected a standalone single-node lab.'
kubectl wait --for=condition=Ready nodes --all --timeout=300s
step '4/8: Installing Helm and Tetragon'
if ! command -v helm >/dev/null; then
    fetch https://raw.githubusercontent.com/helm/helm/main/scripts/get "$TMP/helm.sh"
    if [[ -n $HELM_VERSION ]]; then DESIRED_VERSION="$HELM_VERSION" bash "$TMP/helm.sh"; else bash "$TMP/helm.sh"; fi
fi
helm repo add cilium https://helm.cilium.io --force-update
helm repo update cilium
if helm status tetragon -n kube-system >/dev/null 2>&1; then
    actual=$(helm list -n kube-system -f '^tetragon$' -o json | jq -r '.[0].chart // ""')
    [[ $actual == "tetragon-$TETRAGON_VERSION" ]] || fail "Existing chart $actual differs from requested $TETRAGON_VERSION; no automatic upgrade."
else
    helm install tetragon cilium/tetragon -n kube-system --version "$TETRAGON_VERSION" --wait --timeout 10m
fi
kubectl rollout status daemonset/tetragon -n kube-system --timeout=300s
kubectl wait --for=condition=Established crd/tracingpolicies.cilium.io --timeout=120s
kubectl kustomize "$CLUSTER_PATH/policies" | kubectl apply --dry-run=server -f -
step '5/8: Installing Flux CLI and configuring GitOps'
if ! command -v flux >/dev/null; then
    fetch https://fluxcd.io/install.sh "$TMP/flux.sh"
    FLUX_VERSION="$FLUX_VERSION" bash "$TMP/flux.sh"
fi
flux check --pre
if kubectl get gitrepository flux-system -n flux-system >/dev/null 2>&1 && kubectl get kustomization flux-system -n flux-system >/dev/null 2>&1; then
    url=$(kubectl get gitrepository flux-system -n flux-system -o jsonpath='{.spec.url}')
    case "$url" in "ssh://git@github.com/$GITHUB_USER/$GITHUB_REPO"|"ssh://git@github.com/$GITHUB_USER/$GITHUB_REPO.git"|"https://github.com/$GITHUB_USER/$GITHUB_REPO"|"https://github.com/$GITHUB_USER/$GITHUB_REPO.git") ;; *) fail "Existing Flux source points elsewhere: $url" ;; esac
    [[ $(kubectl get kustomization flux-system -n flux-system -o jsonpath='{.spec.path}') == "./$CLUSTER_PATH" ]] || fail 'Existing Flux path differs.'
    [[ $(kubectl get gitrepository flux-system -n flux-system -o jsonpath='{.spec.ref.branch}') == "$BRANCH" ]] || fail 'Existing Flux branch differs.'
else
    if [[ -z ${GITHUB_TOKEN:-} ]]; then
        read -rsp 'GitHub bootstrap PAT: ' GITHUB_TOKEN
        echo
    fi
    [[ -n $GITHUB_TOKEN ]] || fail 'Empty GitHub token.'
    export GITHUB_TOKEN
    flux bootstrap github --owner="$GITHUB_USER" --repository="$GITHUB_REPO" --branch="$BRANCH" --path="$CLUSTER_PATH" --personal="$GITHUB_PERSONAL" --private=true --token-auth=false --read-write-key=false --version="v${FLUX_VERSION#v}" --timeout=10m
    unset GITHUB_TOKEN
fi
git pull --ff-only origin "$BRANCH"
flux reconcile kustomization flux-system --with-source --timeout=5m
flux check
step '6/8: Confirming all five policies in the sensor'
expected=(ce-001-namespace-access ce-002-suspicious-mount ce-003-pivot-root ce-004-runtime-socket ce-005-namespace-file-access)
for policy in "${expected[@]}"; do kubectl get tracingpolicy "$policy" >/dev/null; done
for attempt in $(seq 1 30); do
    status=$(kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra tracingpolicy list)
    ok=true
    for policy in "${expected[@]}"; do
        if ! awk -v p="$policy" '$2==p && $4=="enabled" && /monitor_only/ {found=1} END{exit !found}' <<< "$status"; then ok=false; fi
    done
    [[ $ok == true ]] && break
    sleep 5
done
printf '%s\n' "$status"
[[ $ok == true ]] || fail 'Not all five sensor policies are enabled in monitor_only mode.'
step '7/8: Preparing test workload and running local tests'
if [[ -f tests/test-pod.yaml ]]; then
    kubectl apply -f tests/test-pod.yaml
    kubectl wait -n runtime-lab --for=condition=Ready pod/runtime-test --timeout=180s
else
    echo '[WARN] tests/test-pod.yaml not found; skipping test workload.'
fi
[[ -f tests/test_correlation.py ]] || fail 'Correlation unit tests missing from repository.'
step '8/8: Collecting local evidence'
mkdir -p evidence/raw/install
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
EVIDENCE="evidence/raw/install/$STAMP"
mkdir -p "$EVIDENCE"
python3 -m unittest discover -s tests -p 'test_*.py' -v 2>&1 | tee "$EVIDENCE/unit-tests.txt"
flux get all -A | tee "$EVIDENCE/flux-status.txt"
kubectl get nodes -o wide | tee "$EVIDENCE/nodes.txt"
printf '%s\n' "$status" > "$EVIDENCE/tetragon-policies.txt"
helm list -n kube-system > "$EVIDENCE/helm-versions.txt"
git rev-parse HEAD > "$EVIDENCE/git-revision.txt"
uname -r > "$EVIDENCE/kernel.txt"
step "Installation and validation completed. Local evidence: $EVIDENCE"
echo 'Live events: kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra getevents -o json'
echo 'CI execution and actual attack-specific detection coverage require separate verification.'
