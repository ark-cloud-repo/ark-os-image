package dagverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"io/fs"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAllYAMLValid(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	files, err := ValidateAllYAML(root)
	if err != nil {
		t.Fatalf("ValidateAllYAML: %v", err)
	}
	if len(files) < 15 {
		t.Fatalf("expected at least 15 YAML files, found %d", len(files))
	}
}

func TestTalosInlineBudgetAndCNINone(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	if err := ValidateTalosConfigs(root); err != nil {
		t.Fatalf("ValidateTalosConfigs: %v", err)
	}
}

func TestBootstrapDAGInvariants(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	if err := ValidateBootstrapDAG(root); err != nil {
		t.Fatalf("ValidateBootstrapDAG: %v", err)
	}
}

func TestBootstrapDAGConform(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	tlaPath, cfgPath, err := FindPlanningTLAPaths(root)
	if err != nil {
		t.Fatalf("FindPlanningTLAPaths: %v", err)
	}
	tracePath := filepath.Join(t.TempDir(), "bootstrap_dag.ndjson")
	out, err := RunConformanceSequence(tlaPath, cfgPath, tracePath)
	if err != nil {
		t.Fatalf("RunConformanceSequence: %v", err)
	}
	t.Log(out)
}

func TestBootstrapBringupConform(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	tlaPath := filepath.Join(root, "specs", "tla", "BootstrapBringup.tla")
	cfgPath := filepath.Join(root, "specs", "tla", "BootstrapBringup.cfg")
	tracePath := filepath.Join(t.TempDir(), "bootstrap_bringup.ndjson")
	out, err := RunBringupConformanceFromManifests(root, tlaPath, cfgPath, tracePath)
	if err != nil {
		t.Fatalf("RunBringupConformanceFromManifests: %v", err)
	}
	t.Log(out)
}

func mustMakeTestCertChainB64(t *testing.T) (caPEM []byte, leafChainPEM []byte, keyPEM []byte, caB64 string, tlsB64 string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ark-cluster-ca"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ark-control-plane"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "ark-control-plane", "ark-control-plane.ark-system.svc", "ark-control-plane.ark-system.svc.cluster.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafChainPEM = append(append([]byte(nil), leafPEM...), caPEM...)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	caB64 = base64.StdEncoding.EncodeToString(caPEM)
	tlsB64 = base64.StdEncoding.EncodeToString(leafChainPEM)
	return caPEM, leafChainPEM, keyPEM, caB64, tlsB64
}

func makeKSObs(name string, ready bool) FluxKustomizationObs {
	status := "False"
	if ready {
		status = "True"
	}
	var out FluxKustomizationObs
	out.Metadata = K8sObjectMeta{Name: name, Namespace: "flux-system"}
	out.Status.Conditions = []K8sCondition{{Type: "Ready", Status: status}}
	return out
}

func makeDepObs(ns, name string, readyReplicas int32) K8sDeploymentObs {
	var out K8sDeploymentObs
	one := int32(1)
	out.Metadata = K8sObjectMeta{Name: name, Namespace: ns}
	out.Spec.Replicas = &one
	out.Status.Replicas = 1
	out.Status.ReadyReplicas = readyReplicas
	return out
}

func makePVCObs(ns, name, phase string) K8sPVCObs {
	var out K8sPVCObs
	out.Metadata = K8sObjectMeta{Name: name, Namespace: ns}
	out.Status.Phase = phase
	return out
}

func makeGitRepoObs(name string, ready bool, withArtifact bool) FluxGitRepositoryObs {
	status := "False"
	if ready {
		status = "True"
	}
	var out FluxGitRepositoryObs
	out.Metadata = K8sObjectMeta{Name: name, Namespace: "flux-system"}
	out.Spec.URL = "https://ark-control-plane.ark-system.svc.cluster.local:8443/internal/git/state.git"
	out.Spec.SecretRef = &struct {
		Name string `json:"name,omitempty"`
	}{Name: "ark-git-internal-token"}
	out.Status.Conditions = []K8sCondition{{Type: "Ready", Status: status}}
	if withArtifact {
		out.Status.Artifact = &FluxArtifact{
			Revision: "main@sha1:0123456789abcdef0123456789abcdef01234567",
			Digest:   "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		}
	}
	return out
}

func TestBuildBringupTraceFromFluxJSONConform(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	_, _, _, caB64, tlsB64 := mustMakeTestCertChainB64(t)
	validSecrets := []K8sSecretObs{
		{Metadata: K8sObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"}, Data: map[string]string{"ca.crt": caB64}},
		{Metadata: K8sObjectMeta{Name: "ark-control-plane-tls", Namespace: "ark-system"}, Data: map[string]string{"tls.crt": tlsB64}},
	}

	snapshots := []ClusterBringupSnapshot{
		{
			Kustomizations: []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true)},
			Deployments:    []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 0), makeDepObs("ark-system", "ark-control-plane", 0)},
			PVCs:           []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Pending")},
			Secrets:        validSecrets,
		},
		{
			Kustomizations: []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true), makeKSObs("ark-stage-1-csi-git", true)},
			Deployments:    []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1), makeDepObs("ark-system", "ark-control-plane", 0)},
			PVCs:           []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Pending")},
			Secrets:        validSecrets,
		},
		{
			Kustomizations: []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true), makeKSObs("ark-stage-1-csi-git", true), makeKSObs("ark-stage-2-kubevirt", true)},
			Deployments:    []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1), makeDepObs("ark-system", "ark-control-plane", 0)},
			PVCs:           []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Pending")},
			Secrets:        validSecrets,
		},
		{
			Kustomizations: []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true), makeKSObs("ark-stage-1-csi-git", true), makeKSObs("ark-stage-2-kubevirt", true)},
			Deployments:    []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1), makeDepObs("ark-system", "ark-control-plane", 0)},
			PVCs:           []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Bound")},
			Secrets:        validSecrets,
		},
		{
			Kustomizations:  []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true), makeKSObs("ark-stage-1-csi-git", true), makeKSObs("ark-stage-2-kubevirt", true), makeKSObs("ark-stage-3-ark-core", true)},
			GitRepositories: []FluxGitRepositoryObs{makeGitRepoObs("ark-state-git", true, true)},
			Deployments:     []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1), makeDepObs("ark-system", "ark-control-plane", 1)},
			PVCs:            []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Bound")},
			Secrets:         validSecrets,
		},
		{
			Kustomizations:  []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true), makeKSObs("ark-stage-1-csi-git", true), makeKSObs("ark-stage-2-kubevirt", true), makeKSObs("ark-stage-3-ark-core", true), makeKSObs("ark-tenants", true), makeKSObs("ark-static-infra", true)},
			GitRepositories: []FluxGitRepositoryObs{makeGitRepoObs("ark-state-git", true, true)},
			Deployments:     []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1), makeDepObs("ark-system", "ark-control-plane", 1)},
			PVCs:            []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Bound")},
			Secrets:         validSecrets,
		},
	}

	raw, err := json.Marshal(snapshots)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	obs, err := BuildBringupTraceFromFluxJSON(raw)
	if err != nil {
		t.Fatalf("BuildBringupTraceFromFluxJSON with decoupled PVC/Deployment failed: %v", err)
	}
	if len(obs) != 12 {
		t.Fatalf("expected 12 observations (init + 11 transitions), got %d", len(obs))
	}

	tracePath := filepath.Join(t.TempDir(), "flux_capture.ndjson")
	rec, err := NewFileTraceRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileTraceRecorder: %v", err)
	}
	for _, item := range obs {
		if err := rec.Record(item); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	tlaPath := filepath.Join(root, "specs", "tla", "BootstrapBringup.tla")
	cfgPath := filepath.Join(root, "specs", "tla", "BootstrapBringup.cfg")
	out, err := runEverystateConform(cfgPath, tracePath, tlaPath)
	if err != nil {
		t.Fatalf("everystate conform on Flux JSON trace failed: %v", err)
	}
	t.Log(out)

	t.Run("rejects core ready before PVC bound", func(t *testing.T) {
		badCoreRaw, _ := json.Marshal([]ClusterBringupSnapshot{
			{
				Kustomizations: []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true), makeKSObs("ark-stage-1-csi-git", true), makeKSObs("ark-stage-2-kubevirt", true)},
				Deployments:    []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1), makeDepObs("ark-system", "ark-control-plane", 1)},
				PVCs:           []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Pending")},
				Secrets:        validSecrets,
			},
		})
		if _, err := BuildBringupTraceFromFluxJSON(badCoreRaw); err == nil {
			t.Fatal("expected core ready before PVC Bound to fail")
		}
	})

	t.Run("rejects GitRepository ready without valid CA cert even with secretRef", func(t *testing.T) {
		badCARaw, _ := json.Marshal([]ClusterBringupSnapshot{
			{
				Kustomizations:  []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true), makeKSObs("ark-stage-1-csi-git", true), makeKSObs("ark-stage-2-kubevirt", true), makeKSObs("ark-stage-3-ark-core", true)},
				GitRepositories: []FluxGitRepositoryObs{makeGitRepoObs("ark-state-git", true, true)},
				Deployments:     []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1), makeDepObs("ark-system", "ark-control-plane", 1)},
				PVCs:            []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Bound")},
				Secrets: []K8sSecretObs{
					{Metadata: K8sObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"}, Data: map[string]string{"username": "YXJr"}},
				},
			},
		})
		if _, err := BuildBringupTraceFromFluxJSON(badCARaw); err == nil {
			t.Fatal("expected GitRepository Ready without ca.crt to fail")
		}
	})

	t.Run("rejects GitRepository ready without fetched artifact", func(t *testing.T) {
		noArtifactRaw, _ := json.Marshal([]ClusterBringupSnapshot{
			{
				Kustomizations:  []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true), makeKSObs("ark-stage-1-csi-git", true), makeKSObs("ark-stage-2-kubevirt", true), makeKSObs("ark-stage-3-ark-core", true)},
				GitRepositories: []FluxGitRepositoryObs{makeGitRepoObs("ark-state-git", true, false)},
				Deployments:     []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1), makeDepObs("ark-system", "ark-control-plane", 1)},
				PVCs:            []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Bound")},
				Secrets:         validSecrets,
			},
		})
		if _, err := BuildBringupTraceFromFluxJSON(noArtifactRaw); err == nil {
			t.Fatal("expected GitRepository Ready without status.artifact to fail")
		}
	})
}

func TestBootstrapDAGNegativeMutationsFail(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	realRoot, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	cases := []struct {
		name    string
		relFile string
		oldText string
		newText string
	}{
		{
			name:    "stage3 wait true cycle",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ks.yaml"),
			oldText: "wait: false",
			newText: "wait: true",
		},
		{
			name:    "stage1 wait true deadlock",
			relFile: filepath.Join("bootstrap", "stage-1-csi-git", "ks.yaml"),
			oldText: "wait: false",
			newText: "wait: true",
		},
		{
			name:    "local-path audit privileged",
			relFile: filepath.Join("bootstrap", "stage-1-csi-git", "adapters", "local-path", "local-path.yaml"),
			oldText: "pod-security.kubernetes.io/audit: baseline",
			newText: "pod-security.kubernetes.io/audit: privileged",
		},
		{
			name:    "local-path warn privileged",
			relFile: filepath.Join("bootstrap", "stage-1-csi-git", "adapters", "local-path", "local-path.yaml"),
			oldText: "pod-security.kubernetes.io/warn: baseline",
			newText: "pod-security.kubernetes.io/warn: privileged",
		},
		{
			name:    "control-plane missing tls-cert arg",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- --tls-cert=/etc/ark/tls/tls.crt",
			newText: "- --tls-enabled=true",
		},
		{
			name:    "control-plane missing tls secret volume",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "secretName: ark-control-plane-tls",
			newText: "secretName: wrong-secret",
		},
		{
			name:    "control-plane non-optional tls secret",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "optional: true",
			newText: "optional: false",
		},
		{
			name:    "missing ark-git-ca-sync role",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "name: ark-git-ca-sync",
			newText: "name: other-role",
		},
		{
			name:    "stage3 healthChecks cycle to ark-tenants",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ks.yaml"),
			oldText: "      namespace: ark-system",
			newText: "      namespace: ark-system\n    - apiVersion: kustomize.toolkit.fluxcd.io/v1\n      kind: Kustomization\n      name: ark-tenants\n      namespace: flux-system",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpRoot := t.TempDir()
			if err := copyDirTree(filepath.Join(realRoot, "bootstrap"), filepath.Join(tmpRoot, "bootstrap")); err != nil {
				t.Fatalf("copy bootstrap: %v", err)
			}
			if err := copyDirTree(filepath.Join(realRoot, "state-template"), filepath.Join(tmpRoot, "state-template")); err != nil {
				t.Fatalf("copy state-template: %v", err)
			}
			target := filepath.Join(tmpRoot, tc.relFile)
			raw, err := os.ReadFile(target)
			if err != nil {
				t.Fatalf("ReadFile %s: %v", target, err)
			}
			content := string(raw)
			if !strings.Contains(content, tc.oldText) {
				t.Fatalf("fixture %s missing expected text %q", tc.relFile, tc.oldText)
			}
			mutated := strings.Replace(content, tc.oldText, tc.newText, 1)
			if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			if err := ValidateBootstrapDAG(tmpRoot); err == nil {
				t.Fatalf("expected ValidateBootstrapDAG to reject mutation %q", tc.name)
			}
		})
	}

	t.Run("cross namespace healthCheck Kustomization does not collide", func(t *testing.T) {
		tmpRoot := t.TempDir()
		if err := copyDirTree(filepath.Join(realRoot, "bootstrap"), filepath.Join(tmpRoot, "bootstrap")); err != nil {
			t.Fatalf("copy bootstrap: %v", err)
		}
		if err := copyDirTree(filepath.Join(realRoot, "state-template"), filepath.Join(tmpRoot, "state-template")); err != nil {
			t.Fatalf("copy state-template: %v", err)
		}
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ks.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"      namespace: ark-system",
			"      namespace: ark-system\n    - apiVersion: kustomize.toolkit.fluxcd.io/v1\n      kind: Kustomization\n      name: ark-tenants\n      namespace: other-ns",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err != nil {
			t.Fatalf("expected cross-namespace healthCheck not to collide, got %v", err)
		}
	})
}

func TestTLSSyncInitContainerFreshUpgradeAndBlankPVC(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	docs, err := ParseYAMLDocuments(filepath.Join(root, "bootstrap", "stage-3-ark-core", "ark-core.yaml"))
	if err != nil {
		t.Fatalf("ParseYAMLDocuments ark-core.yaml: %v", err)
	}
	var script string
	for _, doc := range docs {
		if doc["kind"] == "Deployment" && nestedString(doc, "metadata", "name") == "ark-control-plane" {
			for _, raw := range nestedSlice(doc, "spec", "template", "spec", "initContainers") {
				if c, ok := raw.(map[string]any); ok && c["name"] == "tls-sync" {
					cmdSlice, _ := c["command"].([]any)
					if len(cmdSlice) >= 4 {
						script, _ = cmdSlice[3].(string)
					}
				}
			}
		}
	}
	if strings.TrimSpace(script) == "" {
		t.Fatal("failed to extract tls-sync script from ark-core.yaml")
	}

	writeFakeKubectl := func(binDir, stateDir string) {
		scriptBody := `#!/bin/sh
set -eu
STATE_DIR="${FAKE_KUBECTL_DIR:?}"
if [ "$1" = "-n" ] && [ "$2" = "flux-system" ] && [ "$3" = "get" ] && [ "$4" = "secret" ] && [ "$5" = "ark-git-internal-token" ]; then
  if [ "${6:-}" = "-o" ] && [ "${7:-}" = "jsonpath={.data.ca\\.crt}" ]; then
    if [ -f "$STATE_DIR/ca.b64" ]; then
      cat "$STATE_DIR/ca.b64"
    fi
    exit 0
  fi
  test -f "$STATE_DIR/secret_exists"
  exit 0
fi
if [ "$1" = "-n" ] && [ "$2" = "flux-system" ] && [ "$3" = "patch" ] && [ "$4" = "secret" ] && [ "$5" = "ark-git-internal-token" ]; then
  for arg in "$@"; do
    extracted="$(printf '%s' "$arg" | sed -n 's/.*"ca\.crt":"\([^"]*\)".*/\1/p')"
    if [ -n "$extracted" ]; then
      printf '%s' "$extracted" > "$STATE_DIR/ca.b64"
      break
    fi
  done
  COUNT="$(cat "$STATE_DIR/patch_count" 2>/dev/null || echo 0)"
  echo $((COUNT + 1)) > "$STATE_DIR/patch_count"
  exit 0
fi
exit 1
`
		if err := os.WriteFile(filepath.Join(binDir, "kubectl"), []byte(scriptBody), 0o755); err != nil {
			t.Fatalf("write fake kubectl: %v", err)
		}
	}

	runSync := func(t *testing.T, secDir, pvcDir, outDir, fakeState string) {
		t.Helper()
		binDir := t.TempDir()
		writeFakeKubectl(binDir, fakeState)
		cmd := exec.Command("/bin/sh", "-eu", "-c", script)
		cmd.Env = append(
			os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"ARK_TLS_SECRET_DIR="+secDir,
			"ARK_PVC_TLS_DIR="+pvcDir,
			"ARK_OUT_TLS_DIR="+outDir,
			"FAKE_KUBECTL_DIR="+fakeState,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("tls-sync script failed: %v\n%s", err, string(out))
		}
	}

	verifyChain := func(t *testing.T, crtPath, caPath string) {
		t.Helper()
		caRaw, err := os.ReadFile(caPath)
		if err != nil {
			t.Fatalf("ReadFile ca: %v", err)
		}
		crtRaw, err := os.ReadFile(crtPath)
		if err != nil {
			t.Fatalf("ReadFile crt: %v", err)
		}
		caBlk, _ := pem.Decode(caRaw)
		if caBlk == nil {
			t.Fatal("invalid CA PEM")
		}
		caCert, err := x509.ParseCertificate(caBlk.Bytes)
		if err != nil {
			t.Fatalf("ParseCertificate CA: %v", err)
		}
		crtBlk, _ := pem.Decode(crtRaw)
		if crtBlk == nil {
			t.Fatal("invalid leaf PEM")
		}
		leafCert, err := x509.ParseCertificate(crtBlk.Bytes)
		if err != nil {
			t.Fatalf("ParseCertificate leaf: %v", err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(caCert)
		if _, err := leafCert.Verify(x509.VerifyOptions{
			DNSName: "ark-control-plane.ark-system.svc.cluster.local",
			Roots:   roots,
		}); err != nil {
			t.Fatalf("leaf verify against synced ca.crt failed: %v", err)
		}
	}

	caPEM, chainPEM, keyPEM, wantCAB64, _ := mustMakeTestCertChainB64(t)

	t.Run("fresh install uses installer secret and syncs Flux CA", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		fakeState := filepath.Join(tmp, "fake")
		_ = os.MkdirAll(secDir, 0o755)
		_ = os.MkdirAll(fakeState, 0o755)
		_ = os.WriteFile(filepath.Join(fakeState, "secret_exists"), []byte("1"), 0o600)
		_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "tls.key"), keyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caPEM, 0o644)

		runSync(t, secDir, pvcDir, outDir, fakeState)
		verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "ca.crt"))
		gotB64, _ := os.ReadFile(filepath.Join(fakeState, "ca.b64"))
		if strings.TrimSpace(string(gotB64)) != wantCAB64 {
			t.Fatalf("patched ca.crt mismatch: got %d bytes, want %d", len(gotB64), len(wantCAB64))
		}
	})

	t.Run("v0.2.1 upgrade without tls secret uses PVC cert and patches Flux CA idempotently", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "missing-sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		fakeState := filepath.Join(tmp, "fake")
		_ = os.MkdirAll(pvcDir, 0o755)
		_ = os.MkdirAll(fakeState, 0o755)
		_ = os.WriteFile(filepath.Join(fakeState, "secret_exists"), []byte("1"), 0o600)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)

		runSync(t, secDir, pvcDir, outDir, fakeState)
		verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "ca.crt"))
		gotB64, _ := os.ReadFile(filepath.Join(fakeState, "ca.b64"))
		if strings.TrimSpace(string(gotB64)) != wantCAB64 {
			t.Fatalf("upgraded ca.crt mismatch")
		}
		runSync(t, secDir, pvcDir, outDir, fakeState)
		patchesRaw, _ := os.ReadFile(filepath.Join(fakeState, "patch_count"))
		if strings.TrimSpace(string(patchesRaw)) != "1" {
			t.Fatalf("expected idempotent 1 patch, got %q", strings.TrimSpace(string(patchesRaw)))
		}
	})

	t.Run("blank PVC generates valid CA and leaf with openssl and patches Flux CA", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "missing-sec")
		pvcDir := filepath.Join(tmp, "empty-pvc")
		outDir := filepath.Join(tmp, "out")
		fakeState := filepath.Join(tmp, "fake")
		_ = os.MkdirAll(fakeState, 0o755)
		_ = os.WriteFile(filepath.Join(fakeState, "secret_exists"), []byte("1"), 0o600)

		runSync(t, secDir, pvcDir, outDir, fakeState)
		verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "ca.crt"))
		gotB64Raw, err := os.ReadFile(filepath.Join(fakeState, "ca.b64"))
		if err != nil || len(strings.TrimSpace(string(gotB64Raw))) == 0 {
			t.Fatalf("expected non-empty patched ca.crt from generated CA, err=%v", err)
		}
		decodedCA, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(gotB64Raw)))
		if err != nil {
			t.Fatalf("decode patched ca.crt: %v", err)
		}
		wantCA, _ := os.ReadFile(filepath.Join(outDir, "ca.crt"))
		if string(decodedCA) != string(wantCA) {
			t.Fatal("patched ca.b64 does not decode to generated ca.crt")
		}
	})
}

func copyDirTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
}
