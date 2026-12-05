#!/usr/bin/env bash
set -euo pipefail

OUT_FILE="${1:-flux-bringup-observations.json}"
TIMEOUT_SECS="${ARK_CAPTURE_TIMEOUT_SECS:-900}"
POLL_INTERVAL_SECS="${ARK_CAPTURE_POLL_SECS:-5}"
HTTPS_ENDPOINT="${ARK_CONTROL_PLANE_HTTPS_ENDPOINT:-127.0.0.1:30443}"
TLS_SERVER_NAME="ark-control-plane.ark-system.svc.cluster.local"
EXPECTED_GIT_REVISION="${ARK_EXPECTED_GIT_REVISION:-}"

command -v kubectl >/dev/null 2>&1 || { echo "kubectl is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }

SNAPSHOTS="[]"
DEADLINE=$(( $(date +%s) + TIMEOUT_SECS ))

probe_leaf_crt_b64() {
  local pem_out
  pem_out="$(openssl s_client -servername "$TLS_SERVER_NAME" -connect "$HTTPS_ENDPOINT" </dev/null 2>/dev/null | openssl x509 -outform PEM 2>/dev/null || true)"
  if [ -n "$pem_out" ]; then
    printf '%s\n' "$pem_out" | base64 | tr -d '\n'
  fi
}

while true; do
  KS_JSON="$(kubectl get kustomizations.kustomize.toolkit.fluxcd.io -n flux-system -o json 2>/dev/null || echo '{"items":[]}')"
  GR_JSON="$(kubectl get gitrepositories.source.toolkit.fluxcd.io -n flux-system -o json 2>/dev/null || echo '{"items":[]}')"
  DEPLOY_JSON="$(kubectl get deployments -A -o json 2>/dev/null || echo '{"items":[]}')"
  PVC_JSON="$(kubectl get pvc -n ark-system -o json 2>/dev/null || echo '{"items":[]}')"
  FLUX_GIT_SEC="$(kubectl get secret ark-git-internal-token -n flux-system -o json 2>/dev/null || echo '{}')"
  ARK_TLS_SEC="$(kubectl get secret ark-control-plane-tls -n ark-system -o json 2>/dev/null || echo '{}')"
  LEAF_B64="$(probe_leaf_crt_b64)"

  SNAP="$(jq -n \
    --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg expRev "$EXPECTED_GIT_REVISION" \
    --arg endpoint "$HTTPS_ENDPOINT" \
    --arg sni "$TLS_SERVER_NAME" \
    --arg leafB64 "$LEAF_B64" \
    --argjson ks "$KS_JSON" \
    --argjson gr "$GR_JSON" \
    --argjson dep "$DEPLOY_JSON" \
    --argjson pvc "$PVC_JSON" \
    --argjson gsec "$FLUX_GIT_SEC" \
    --argjson tsec "$ARK_TLS_SEC" \
    '{
      capturedAt: $now,
      expectedGitRevision: (if $expRev != "" then $expRev else null end),
      kustomizations: [($ks.items // [])[] | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace, generation: (.metadata.generation // 0)},
        status: {
          observedGeneration: (.status.observedGeneration // 0),
          conditions: ((.status.conditions // []) | map({type, status, reason, message, observedGeneration}))
        }
      }],
      gitRepositories: [($gr.items // [])[] | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace, generation: (.metadata.generation // 0)},
        spec: {url: .spec.url, secretRef: .spec.secretRef},
        status: {
          observedGeneration: (.status.observedGeneration // 0),
          conditions: ((.status.conditions // []) | map({type, status, reason, message, observedGeneration})),
          artifact: (if .status.artifact then {revision: .status.artifact.revision, digest: .status.artifact.digest} else null end)
        }
      }],
      deployments: [($dep.items // [])[] | select((.metadata.namespace == "local-path-storage" and .metadata.name == "local-path-provisioner") or (.metadata.namespace == "ark-system" and (.metadata.name == "ark-control-plane" or .metadata.name == "ark-web-console"))) | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace, generation: (.metadata.generation // 0)},
        spec: {replicas: (.spec.replicas // 1)},
        status: {observedGeneration: (.status.observedGeneration // 0), replicas: (.status.replicas // 0), readyReplicas: (.status.readyReplicas // 0)}
      }],
      pvcs: [($pvc.items // [])[] | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace},
        status: {phase: (.status.phase // "Pending")}
      }],
      secrets: ([
        (if ($gsec.metadata.name // "") == "ark-git-internal-token" then {
          metadata: {name: $gsec.metadata.name, namespace: $gsec.metadata.namespace},
          data: (if ($gsec.data["ca.crt"] // "") != "" then {"ca.crt": $gsec.data["ca.crt"]} else {} end)
        } else empty end),
        (if ($tsec.metadata.name // "") == "ark-control-plane-tls" then {
          metadata: {name: $tsec.metadata.name, namespace: $tsec.metadata.namespace},
          data: (if ($tsec.data["tls.crt"] // "") != "" then {"tls.crt": $tsec.data["tls.crt"]} else {} end)
        } else empty end)
      ]),
      tlsProbe: (if $leafB64 != "" then {endpoint: $endpoint, serverName: $sni, presentedLeafCrt: $leafB64} else null end)
    } | with_entries(select(.value != null))')"

  SNAPSHOTS="$(jq -c --argjson s "$SNAP" '. + [$s]' <<<"$SNAPSHOTS")"
  printf '%s\n' "$SNAPSHOTS" | jq '.' > "$OUT_FILE"

  TENANTS_OK="$(jq -r '.kustomizations[] | select(.metadata.name=="ark-tenants" and .metadata.generation > 0 and .status.observedGeneration == .metadata.generation) | .status.conditions[]? | select(.type=="Ready") | .status' <<<"$SNAP" | head -n1)"
  STATIC_OK="$(jq -r '.kustomizations[] | select(.metadata.name=="ark-static-infra" and .metadata.generation > 0 and .status.observedGeneration == .metadata.generation) | .status.conditions[]? | select(.type=="Ready") | .status' <<<"$SNAP" | head -n1)"
  GIT_OK="$(jq -r '.gitRepositories[] | select(.metadata.name=="ark-state-git" and .metadata.generation > 0 and .status.observedGeneration == .metadata.generation and (.status.artifact.revision // "") != "" and (.status.artifact.digest // "") != "") | .status.conditions[]? | select(.type=="Ready") | .status' <<<"$SNAP" | head -n1)"
  LEAF_OK="$(jq -r '.tlsProbe.presentedLeafCrt // ""' <<<"$SNAP")"
  if [ "$TENANTS_OK" = "True" ] && [ "$STATIC_OK" = "True" ] && [ "$GIT_OK" = "True" ] && [ -n "$LEAF_OK" ]; then
    echo "Captured complete Flux bringup observations to $OUT_FILE"
    exit 0
  fi

  if [ "$(date +%s)" -ge "$DEADLINE" ]; then
    echo "Timed out waiting for converged Flux bringup + TLS leaf probe; partial captures saved to $OUT_FILE" >&2
    exit 1
  fi
  sleep "$POLL_INTERVAL_SECS"
done
