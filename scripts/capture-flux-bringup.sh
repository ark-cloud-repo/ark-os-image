#!/usr/bin/env bash
set -euo pipefail

SERVICE_ENDPOINT="ark-control-plane.ark-system.svc.cluster.local:8443"
TLS_SERVER_NAME="ark-control-plane.ark-system.svc.cluster.local"
OUT_FILE="flux-bringup-observations.json"
TIMEOUT_SECS="${ARK_CAPTURE_TIMEOUT_SECS:-900}"
POLL_INTERVAL_SECS="${ARK_CAPTURE_POLL_SECS:-5}"
PROBE_ENDPOINT="${ARK_CONTROL_PLANE_TLS_ENDPOINT:-}"
EXPECTED_GIT_REVISION="${ARK_EXPECTED_GIT_REVISION:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --control-plane-tls-endpoint=*)
      PROBE_ENDPOINT="${1#*=}"
      shift
      ;;
    --control-plane-tls-endpoint)
      PROBE_ENDPOINT="${2:-}"
      shift 2
      ;;
    --expected-git-revision=*)
      EXPECTED_GIT_REVISION="${1#*=}"
      shift
      ;;
    --expected-git-revision)
      EXPECTED_GIT_REVISION="${2:-}"
      shift 2
      ;;
    *)
      OUT_FILE="$1"
      shift
      ;;
  esac
done

if [ -z "$EXPECTED_GIT_REVISION" ]; then
  echo "ARK_EXPECTED_GIT_REVISION (or --expected-git-revision) is required" >&2
  exit 1
fi

if [[ "$PROBE_ENDPOINT" == *:30443 ]]; then
  echo "Refusing TLS endpoint $PROBE_ENDPOINT: port 30443 is ark-web-console NodePort, not $SERVICE_ENDPOINT" >&2
  exit 1
fi

command -v kubectl >/dev/null 2>&1 || { echo "kubectl is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }

SNAPSHOTS="[]"
DEADLINE=$(( $(date +%s) + TIMEOUT_SECS ))
PF_PID=""
PF_LOG=""

cleanup_pf() {
  if [ -n "$PF_PID" ]; then
    kill "$PF_PID" >/dev/null 2>&1 || true
    wait "$PF_PID" >/dev/null 2>&1 || true
    PF_PID=""
  fi
  if [ -n "$PF_LOG" ] && [ -f "$PF_LOG" ]; then
    rm -f "$PF_LOG"
    PF_LOG=""
  fi
}
trap cleanup_pf EXIT

probe_leaf_crt_b64() {
  LEAF_B64=""
  LAST_PROBE_TARGET="$PROBE_ENDPOINT"
  local pf_tmp=""
  if [ -z "$LAST_PROBE_TARGET" ]; then
    pf_tmp="$(mktemp)"
    PF_LOG="$pf_tmp"
    kubectl -n ark-system port-forward svc/ark-control-plane :8443 >"$PF_LOG" 2>&1 &
    PF_PID="$!"
    local waited=0
    local local_port=""
    while [ "$waited" -lt 20 ]; do
      local_port="$(sed -n 's/.*127\.0\.0\.1:\([0-9][0-9]*\).*/\1/p' "$PF_LOG" | head -n1 || true)"
      if [ -n "$local_port" ]; then
        LAST_PROBE_TARGET="127.0.0.1:${local_port}"
        break
      fi
      sleep 0.25
      waited=$((waited + 1))
    done
  fi
  if [ -z "$LAST_PROBE_TARGET" ]; then
    cleanup_pf
    return 0
  fi
  local pem_out
  pem_out="$(openssl s_client -servername "$TLS_SERVER_NAME" -connect "$LAST_PROBE_TARGET" </dev/null 2>/dev/null | openssl x509 -outform PEM 2>/dev/null || true)"
  cleanup_pf
  if [ -n "$pem_out" ]; then
    LEAF_B64="$(printf '%s\n' "$pem_out" | base64 | tr -d '\n')"
  fi
}

while true; do
  KS_JSON="$(kubectl get kustomizations.kustomize.toolkit.fluxcd.io -n flux-system -o json 2>/dev/null || echo '{"items":[]}')"
  GR_JSON="$(kubectl get gitrepositories.source.toolkit.fluxcd.io -n flux-system -o json 2>/dev/null || echo '{"items":[]}')"
  DEPLOY_JSON="$(kubectl get deployments -A -o json 2>/dev/null || echo '{"items":[]}')"
  PVC_JSON="$(kubectl get pvc -n ark-system -o json 2>/dev/null || echo '{"items":[]}')"
  FLUX_CA_B64="$(kubectl get secret ark-git-internal-token -n flux-system -o jsonpath='{.data.ca\.crt}' 2>/dev/null || true)"
  ARK_TLS_CRT_B64="$(kubectl get secret ark-control-plane-tls -n ark-system -o jsonpath='{.data.tls\.crt}' 2>/dev/null || true)"
  probe_leaf_crt_b64

  SNAP="$(jq -n \
    --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg expRev "$EXPECTED_GIT_REVISION" \
    --arg svcEndpoint "$SERVICE_ENDPOINT" \
    --arg probeTarget "$LAST_PROBE_TARGET" \
    --arg sni "$TLS_SERVER_NAME" \
    --arg leafB64 "$LEAF_B64" \
    --arg fluxCaB64 "$FLUX_CA_B64" \
    --arg arkTlsCrtB64 "$ARK_TLS_CRT_B64" \
    --argjson ks "$KS_JSON" \
    --argjson gr "$GR_JSON" \
    --argjson dep "$DEPLOY_JSON" \
    --argjson pvc "$PVC_JSON" \
    '{
      capturedAt: $now,
      expectedGitRevision: $expRev,
      kustomizations: [($ks.items // [])[] | {
        metadata: {name: .metadata.name, namespace: .metadata.namespace, generation: (.metadata.generation // 0)},
        status: {
          observedGeneration: (.status.observedGeneration // 0),
          lastAppliedRevision: (.status.lastAppliedRevision // ""),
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
        (if $fluxCaB64 != "" then {
          metadata: {name: "ark-git-internal-token", namespace: "flux-system"},
          data: {"ca.crt": $fluxCaB64}
        } else empty end),
        (if $arkTlsCrtB64 != "" then {
          metadata: {name: "ark-control-plane-tls", namespace: "ark-system"},
          data: {"tls.crt": $arkTlsCrtB64}
        } else empty end)
      ]),
      tlsProbe: (if $leafB64 != "" then {endpoint: $svcEndpoint, probeTarget: $probeTarget, serverName: $sni, presentedLeafCrt: $leafB64} else null end)
    } | with_entries(select(.value != null))')"

  SNAPSHOTS="$(jq -c --argjson s "$SNAP" '. + [$s]' <<<"$SNAPSHOTS")"
  printf '%s\n' "$SNAPSHOTS" | jq '.' > "$OUT_FILE"

  CONVERGED="$(jq -r --arg exp "$EXPECTED_GIT_REVISION" '
    def ks_ready($n): any(.kustomizations[]; .metadata.generation as $gen | .metadata.name == $n and $gen > 0 and .status.observedGeneration == $gen and any(.status.conditions[]?; .type == "Ready" and .status == "True" and ((.observedGeneration // 0) == 0 or .observedGeneration == $gen)));
    def ks_applied($n): any(.kustomizations[]; .metadata.name == $n and .metadata.generation > 0 and .status.observedGeneration == .metadata.generation and .status.lastAppliedRevision == $exp and any(.status.conditions[]?; .type == "Ready" and .status == "True"));
    def dep_ready($ns; $n): any(.deployments[]; .metadata.namespace == $ns and .metadata.name == $n and .metadata.generation > 0 and .status.observedGeneration == .metadata.generation and .status.readyReplicas >= (.spec.replicas // 1));
    def pvc_bound($ns; $n): any(.pvcs[]; .metadata.namespace == $ns and .metadata.name == $n and .status.phase == "Bound");
    def git_ready: any(.gitRepositories[]; .metadata.name == "ark-state-git" and .metadata.generation > 0 and .status.observedGeneration == .metadata.generation and .status.artifact.revision == $exp and (.status.artifact.digest // "") != "" and any(.status.conditions[]?; .type == "Ready" and .status == "True"));
    (ks_ready("ark-stage-0-cni") and ks_ready("ark-stage-1-csi-git") and ks_ready("ark-stage-2-kubevirt") and ks_ready("ark-stage-3-ark-core") and dep_ready("local-path-storage"; "local-path-provisioner") and dep_ready("ark-system"; "ark-control-plane") and pvc_bound("ark-system"; "ark-state-git") and git_ready and ks_applied("ark-tenants") and ks_applied("ark-static-infra") and ((.tlsProbe.presentedLeafCrt // "") != "") and any(.secrets[]; .metadata.namespace == "flux-system" and .metadata.name == "ark-git-internal-token" and (.data["ca.crt"] // "") != ""))
  ' <<<"$SNAP")"
  if [ "$CONVERGED" = "true" ]; then
    echo "Captured complete converged Flux bringup observations to $OUT_FILE"
    exit 0
  fi

  if [ "$(date +%s)" -ge "$DEADLINE" ]; then
    echo "Timed out waiting for converged Flux bringup + TLS leaf probe; partial captures saved to $OUT_FILE" >&2
    exit 1
  fi
  sleep "$POLL_INTERVAL_SECS"
done
