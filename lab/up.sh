#!/usr/bin/env bash
# Recreate the lazyistio lab: kind cluster + Istio (demo profile) + bookinfo.
# NODE_IMAGE picks the version of Kubernetes, as in kindest/node:v1.34.3.
# With --ambient, another cluster with the ambient profile, three nodes and a waypoint.
# Teardown: kind delete cluster --name lazyistio-lab (or lazyistio-ambient)
set -euo pipefail

MODE="sidecar"
CLUSTER="lazyistio-lab"
case "${1:-}" in
  "") ;;
  --ambient) MODE="ambient"; CLUSTER="lazyistio-ambient" ;;
  *) echo "usage: $0 [--ambient]" >&2; exit 2 ;;
esac
GATEWAY_API="https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.4.0/standard-install.yaml"
CTX="kind-${CLUSTER}"
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for tool in docker kind kubectl istioctl; do
  command -v "$tool" >/dev/null || { echo "$tool is required, and was not found" >&2; exit 1; }
done

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  echo "cluster '$CLUSTER' already exists — skipping kind create"
else
  CONFIG=()
  [ "$MODE" = "ambient" ] && CONFIG=(--config "$LAB_DIR/ambient-kind.yaml")
  kind create cluster --name "$CLUSTER" ${NODE_IMAGE:+--image "$NODE_IMAGE"} ${CONFIG[@]+"${CONFIG[@]}"}
fi

kubectl config use-context "$CTX" >/dev/null

if [ "$MODE" = "ambient" ]; then
  echo "== installing the Gateway API and istio (ambient profile) =="
  kubectl --context "$CTX" apply --server-side -f "$GATEWAY_API"
  istioctl install --set profile=ambient -y --context "$CTX"

  echo "== deploying bookinfo, its waypoint and policies =="
  kubectl --context "$CTX" label namespace default istio.io/dataplane-mode=ambient --overwrite
  kubectl --context "$CTX" apply -f "$LAB_DIR/bookinfo.yaml"
  istioctl waypoint apply -n default --enroll-namespace --overwrite --wait --context "$CTX"
  kubectl --context "$CTX" apply -f "$LAB_DIR/ambient.yaml"
  case "$(istioctl version --remote=false)" in
    *1.29.*) echo "Istio 1.29 does not know source.trustDomain: no policy with it" ;;
    *) kubectl --context "$CTX" apply -f "$LAB_DIR/ambient-trust-domain.yaml" ;;
  esac

  echo "== waiting for the rollouts =="
  kubectl --context "$CTX" wait deploy --all -n default --for=condition=Available --timeout=300s
  kubectl --context "$CTX" wait deploy --all -n legacy --for=condition=Available --timeout=300s
  kubectl --context "$CTX" wait deploy --all -n direct --for=condition=Available --timeout=300s
  echo "done. context: $CTX"
  exit 0
fi

echo "== installing istio (demo profile) =="
istioctl install --set profile=demo -y --context "$CTX"

echo "== labeling default ns for injection =="
kubectl --context "$CTX" label namespace default istio-injection=enabled --overwrite

echo "== deploying bookinfo =="
kubectl --context "$CTX" apply -f "$LAB_DIR/bookinfo.yaml"

echo "== waiting for bookinfo rollout =="
kubectl --context "$CTX" wait deploy --all -n default --for=condition=available --timeout=300s

echo "== deploying bookinfo networking (Gateway/VS/DR/AP/PA) =="
kubectl --context "$CTX" apply -f "$LAB_DIR/bookinfo-networking.yaml"

echo "done. context: $CTX"
