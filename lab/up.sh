#!/usr/bin/env bash
# Recreate the lazyistio lab: kind cluster + Istio (demo profile) + bookinfo.
# NODE_IMAGE picks the version of Kubernetes, as in kindest/node:v1.34.3.
# Teardown: kind delete cluster --name lazyistio-lab
set -euo pipefail

CLUSTER="lazyistio-lab"
CTX="kind-${CLUSTER}"
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for tool in docker kind kubectl istioctl; do
  command -v "$tool" >/dev/null || { echo "$tool is required, and was not found" >&2; exit 1; }
done

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  echo "cluster '$CLUSTER' already exists — skipping kind create"
else
  kind create cluster --name "$CLUSTER" ${NODE_IMAGE:+--image "$NODE_IMAGE"}
fi

kubectl config use-context "$CTX" >/dev/null

echo "== installing istio (demo profile) =="
istioctl install --set profile=demo -y --context "$CTX"

echo "== labeling default ns for injection =="
kubectl --context "$CTX" label namespace default istio-injection=enabled --overwrite

echo "== deploying bookinfo =="
kubectl --context "$CTX" apply -f "$LAB_DIR/bookinfo.yaml" -f "$LAB_DIR/slow.yaml"

echo "== waiting for bookinfo rollout =="
kubectl --context "$CTX" wait deploy --all -n default --for=condition=available --timeout=300s

echo "== deploying bookinfo networking (Gateway/VS/DR/AP/PA) =="
kubectl --context "$CTX" apply -f "$LAB_DIR/bookinfo-networking.yaml"

echo "done. context: $CTX"
