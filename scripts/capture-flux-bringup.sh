#!/usr/bin/env bash
set -euo pipefail

OUT_FILE="${1:-flux-bringup-observations.json}"
TIMEOUT_SECS="${ARK_CAPTURE_TIMEOUT_SECS:-900}"
POLL_INTERVAL_SECS="${ARK_CAPTURE_POLL_SECS:-5}"

command -v kubectl >/dev/null 2>&1 || { echo "kubectl is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }

SNAPSHOTS="[]"
DEADLINE=$(( $(date +%s) + TIMEOUT_SECS ))

while true; do
  KS_JSON="$(kubectl get kustomizations.kustomize.toolkit.fluxcd.io -n flux-system -o json 2>/dev/null || echo '{"items":[]}')"
  GR_JSON="$(kubectl get gitrepositories.source.toolkit.fluxcd.io -n flux-system -o json 2>/dev/null || echo '{"items":[]}')"
  DEPLOY_JSON="$(kubectl get deployments -A -o json 2>/dev/null || echo '{"items":[]}')"
  PVC_JSON="$(kubectl get pvc -n ark-system -o json 2>/dev/null || echo '{"items":[]}')"
  FLUX_GIT_SEC="$(kubectl get secret ark-git-internal-token -n flux-system -o json 2>/dev/null || echo '{}')"
  ARK_TLS_SEC="$(kubectl get secret ark-control-plane-tls -n ark-system -o json 2>/dev/null || echo '{}')"

  SNAP="$(jq -n \
    --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --argjson ks "$KS_JSON" \
    --argjson gr "$GR_JSON" \
    --argjson dep "$DEPLOY_JSON" \
    --argjson pvc "$PVC_JSON" \
    --argjson gsec "$FLUX_GIT_SEC" \
    --argjson tsec "$ARK_TLS_SEC" \
    '{
      capturedAt: $now,
      kustomizations: [($ks.items // [])[] | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace},
        status: {conditions: ((.status.conditions // []) | map({type, status, reason, message}))}
      }],
      gitRepositories: [($gr.items // [])[] | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace},
        spec: {url: .spec.url, secretRef: .spec.secretRef},
        status: {
          conditions: ((.status.conditions // []) | map({type, status, reason, message})),
          artifact: (if .status.artifact then {revision: .status.artifact.revision, digest: .status.artifact.digest} else null end)
        }
      }],
      deployments: [($dep.items // [])[] | select((.metadata.namespace == "local-path-storage" and .metadata.name == "local-path-provisioner") or (.metadata.namespace == "ark-system" and (.metadata.name == "ark-control-plane" or .metadata.name == "ark-web-console"))) | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace},
        spec: {replicas: (.spec.replicas // 1)},
        status: {replicas: (.status.replicas // 0), readyReplicas: (.status.readyReplicas // 0)}
      }],
      pvcs: [($pvc.items // [])[] | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace},
        status: {phase: (.status.phase // "Pending")}
      }],
      secrets: ([
        (if ($gsec.metadata.name // "") != "" then {metadata: {name: $gsec.metadata.name, namespace: $gsec.metadata.namespace}, data: ($gsec.data // {})} else empty end),
        (if ($tsec.metadata.name // "") != "" then {metadata: {name: $tsec.metadata.name, namespace: $tsec.metadata.namespace}, data: ($tsec.data // {})} else empty end)
      ])
    }')"

  SNAPSHOTS="$(jq -c --argjson s "$SNAP" '. + [$s]' <<<"$SNAPSHOTS")"
  printf '%s\n' "$SNAPSHOTS" | jq '.' > "$OUT_FILE"

  TENANTS_OK="$(jq -r '.kustomizations[] | select(.metadata.name=="ark-tenants") | .status.conditions[]? | select(.type=="Ready") | .status' <<<"$SNAP" | head -n1)"
  STATIC_OK="$(jq -r '.kustomizations[] | select(.metadata.name=="ark-static-infra") | .status.conditions[]? | select(.type=="Ready") | .status' <<<"$SNAP" | head -n1)"
  if [ "$TENANTS_OK" = "True" ] && [ "$STATIC_OK" = "True" ]; then
    echo "Captured complete Flux bringup observations to $OUT_FILE"
    exit 0
  fi

  if [ "$(date +%s)" -ge "$DEADLINE" ]; then
    echo "Timed out waiting for ark-tenants and ark-static-infra Ready; partial captures saved to $OUT_FILE" >&2
    exit 1
  fi
  sleep "$POLL_INTERVAL_SECS"
done
