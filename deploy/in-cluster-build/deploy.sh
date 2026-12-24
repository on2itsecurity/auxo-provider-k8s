#!/usr/bin/env bash
# Deploys the in-cluster-build variant to the current kubectl context.
#
# The AUXO API token is taken from (first match):
#   AUXO_TOKEN    environment variable
#   ZTCTL_ALIAS   alias in ~/.ztctl/config.json
#   the existing secret auxo-provider-k8s-token (left untouched)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
ns=auxo-provider-k8s
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

COPYFILE_DISABLE=1 tar -C "$root" -czf "$work/src.tgz" go.mod go.sum cmd internal

kubectl apply -f "$root/deploy/base/namespace.yaml"
kubectl -n $ns create configmap auxo-provider-k8s-src --from-file=src.tgz="$work/src.tgz" \
  --dry-run=client -o yaml | kubectl apply -f -

token=${AUXO_TOKEN:-}
if [ -z "$token" ] && [ -n "${ZTCTL_ALIAS:-}" ]; then
  token=$(jq -r --arg a "$ZTCTL_ALIAS" '.configs[] | select(.alias == $a) | .token' ~/.ztctl/config.json)
  [ -n "$token" ] && [ "$token" != null ] || { echo "alias $ZTCTL_ALIAS not found in ~/.ztctl/config.json" >&2; exit 1; }
fi
if [ -n "$token" ]; then
  # Via stdin, so the token does not show up in the process list.
  printf '%s' "$token" | kubectl -n $ns create secret generic auxo-provider-k8s-token \
    --from-file=AUXO_TOKEN=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -
elif ! kubectl -n $ns get secret auxo-provider-k8s-token >/dev/null 2>&1; then
  echo "no token: set AUXO_TOKEN or ZTCTL_ALIAS, or create secret $ns/auxo-provider-k8s-token" >&2
  exit 1
fi

kubectl apply -k "$here"
kubectl -n $ns rollout restart deployment/auxo-provider-k8s
kubectl -n $ns rollout status deployment/auxo-provider-k8s --timeout=5m
