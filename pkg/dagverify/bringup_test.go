package dagverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeCertChainWithLeafB64(t *testing.T) (caPEM, leafPEM, chainPEM, keyPEM []byte, caB64, leafB64, chainB64, keyB64 string) {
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
	leafPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	chainPEM = append(append([]byte(nil), leafPEM...), caPEM...)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	caB64 = base64.StdEncoding.EncodeToString(caPEM)
	leafB64 = base64.StdEncoding.EncodeToString(leafPEM)
	chainB64 = base64.StdEncoding.EncodeToString(chainPEM)
	keyB64 = base64.StdEncoding.EncodeToString(keyPEM)
	return caPEM, leafPEM, chainPEM, keyPEM, caB64, leafB64, chainB64, keyB64
}

func startMockControlPlaneTLSServer(t *testing.T, chainPEM, keyPEM []byte) (string, func()) {
	t.Helper()
	cert, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	endpoint := strings.TrimPrefix(srv.URL, "https://")
	return endpoint, srv.Close
}

func makeKSObs(name string, ready bool, gen, obsGen int64, appliedRev ...string) FluxKustomizationObs {
	status := "False"
	if ready {
		status = "True"
	}
	var out FluxKustomizationObs
	out.Metadata = K8sObjectMeta{Name: name, Namespace: "flux-system", Generation: gen}
	out.Status.ObservedGeneration = obsGen
	if len(appliedRev) > 0 {
		out.Status.LastAppliedRevision = appliedRev[0]
	}
	out.Status.Conditions = []K8sCondition{{Type: "Ready", Status: status, ObservedGeneration: obsGen}}
	return out
}

func makeDepObs(ns, name string, readyReplicas int32, gen, obsGen int64) K8sDeploymentObs {
	var out K8sDeploymentObs
	one := int32(1)
	out.Metadata = K8sObjectMeta{Name: name, Namespace: ns, Generation: gen}
	out.Spec.Replicas = &one
	out.Status.ObservedGeneration = obsGen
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

func makeGitRepoObs(name string, ready, withArtifact bool, rev string, gen, obsGen int64) FluxGitRepositoryObs {
	status := "False"
	if ready {
		status = "True"
	}
	var out FluxGitRepositoryObs
	out.Metadata = K8sObjectMeta{Name: name, Namespace: "flux-system", Generation: gen}
	out.Spec.URL = "https://ark-control-plane.ark-system.svc.cluster.local:8443/internal/git/state.git"
	out.Spec.SecretRef = &struct {
		Name string `json:"name,omitempty"`
	}{Name: "ark-git-internal-token"}
	out.Status.ObservedGeneration = obsGen
	out.Status.Conditions = []K8sCondition{{Type: "Ready", Status: status, ObservedGeneration: obsGen}}
	if withArtifact {
		out.Status.Artifact = &FluxArtifact{
			Revision: rev,
			Digest:   "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		}
	}
	return out
}

func buildFullConvergedSnapshots(caB64, leafB64, tlsB64 string, includeTLSSecret bool, endpoint string) []ClusterBringupSnapshot {
	gitRev := "main@sha1:0123456789abcdef0123456789abcdef01234567"
	earlySecrets := []K8sSecretObs{
		{Metadata: K8sObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"}, Data: map[string]string{"ca.crt": caB64}},
	}
	fullSecrets := []K8sSecretObs{
		{Metadata: K8sObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"}, Data: map[string]string{"ca.crt": caB64}},
	}
	if includeTLSSecret {
		earlySecrets = append(earlySecrets, K8sSecretObs{Metadata: K8sObjectMeta{Name: "ark-control-plane-tls", Namespace: "ark-system"}, Data: map[string]string{"tls.crt": tlsB64}})
		fullSecrets = append(fullSecrets, K8sSecretObs{Metadata: K8sObjectMeta{Name: "ark-control-plane-tls", Namespace: "ark-system"}, Data: map[string]string{"tls.crt": tlsB64}})
	}
	probe := &TLSProbeObs{
		Endpoint:         "ark-control-plane.ark-system.svc.cluster.local:8443",
		ProbeTarget:      endpoint,
		ServerName:       "ark-control-plane.ark-system.svc.cluster.local",
		PresentedLeafCrt: leafB64,
	}
	return []ClusterBringupSnapshot{
		{
			ExpectedGitRevision: gitRev,
			Kustomizations:      []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true, 1, 1)},
			Deployments:         []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 0, 1, 1), makeDepObs("ark-system", "ark-control-plane", 0, 1, 1)},
			PVCs:                []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Pending")},
			Secrets:             earlySecrets,
		},
		{
			ExpectedGitRevision: gitRev,
			Kustomizations:      []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true, 1, 1), makeKSObs("ark-stage-1-csi-git", true, 1, 1)},
			Deployments:         []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1, 1, 1), makeDepObs("ark-system", "ark-control-plane", 0, 1, 1)},
			PVCs:                []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Pending")},
			Secrets:             earlySecrets,
		},
		{
			ExpectedGitRevision: gitRev,
			Kustomizations:      []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true, 1, 1), makeKSObs("ark-stage-1-csi-git", true, 1, 1), makeKSObs("ark-stage-2-kubevirt", true, 1, 1)},
			Deployments:         []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1, 1, 1), makeDepObs("ark-system", "ark-control-plane", 0, 1, 1)},
			PVCs:                []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Pending")},
			Secrets:             earlySecrets,
		},
		{
			ExpectedGitRevision: gitRev,
			Kustomizations:      []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true, 1, 1), makeKSObs("ark-stage-1-csi-git", true, 1, 1), makeKSObs("ark-stage-2-kubevirt", true, 1, 1)},
			Deployments:         []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1, 1, 1), makeDepObs("ark-system", "ark-control-plane", 0, 1, 1)},
			PVCs:                []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Bound")},
			Secrets:             earlySecrets,
		},
		{
			ExpectedGitRevision: gitRev,
			Kustomizations:      []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true, 1, 1), makeKSObs("ark-stage-1-csi-git", true, 1, 1), makeKSObs("ark-stage-2-kubevirt", true, 1, 1), makeKSObs("ark-stage-3-ark-core", true, 1, 1)},
			GitRepositories:     []FluxGitRepositoryObs{makeGitRepoObs("ark-state-git", true, true, gitRev, 1, 1)},
			Deployments:         []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1, 1, 1), makeDepObs("ark-system", "ark-control-plane", 1, 1, 1)},
			PVCs:                []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Bound")},
			Secrets:             fullSecrets,
			TLSProbe:            probe,
		},
		{
			ExpectedGitRevision: gitRev,
			Kustomizations:      []FluxKustomizationObs{makeKSObs("ark-stage-0-cni", true, 1, 1), makeKSObs("ark-stage-1-csi-git", true, 1, 1), makeKSObs("ark-stage-2-kubevirt", true, 1, 1), makeKSObs("ark-stage-3-ark-core", true, 1, 1), makeKSObs("ark-tenants", true, 1, 1, gitRev), makeKSObs("ark-static-infra", true, 1, 1, gitRev)},
			GitRepositories:     []FluxGitRepositoryObs{makeGitRepoObs("ark-state-git", true, true, gitRev, 1, 1)},
			Deployments:         []K8sDeploymentObs{makeDepObs("local-path-storage", "local-path-provisioner", 1, 1, 1), makeDepObs("ark-system", "ark-control-plane", 1, 1, 1)},
			PVCs:                []K8sPVCObs{makePVCObs("ark-system", "ark-state-git", "Bound")},
			Secrets:             fullSecrets,
			TLSProbe:            probe,
		},
	}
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
	tracePath := filepath.Join(t.TempDir(), "bootstrap_bringup.ndjson")
	out, err := RunBringupConformanceFromManifests(
		root,
		filepath.Join(root, "specs", "tla", "BootstrapBringup.tla"),
		filepath.Join(root, "specs", "tla", "BootstrapBringup.cfg"),
		tracePath,
	)
	if err != nil {
		t.Fatalf("RunBringupConformanceFromManifests: %v", err)
	}
	t.Log(out)
}

func TestCaptureFluxBringupScriptStripsSecretsAndCapturesLeafCert(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	_, _, chainPEM, keyPEM, caB64, _, chainB64, _ := makeCertChainWithLeafB64(t)
	endpoint, closeSrv := startMockControlPlaneTLSServer(t, chainPEM, keyPEM)
	defer closeSrv()

	for _, tc := range []struct {
		name             string
		includeTLSSecret bool
	}{
		{name: "fresh_install", includeTLSSecret: true},
		{name: "v021_pvc_upgrade", includeTLSSecret: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			binDir := filepath.Join(tmp, "bin")
			_ = os.MkdirAll(binDir, 0o755)
			outFile := filepath.Join(tmp, "captured.json")

			tlsCrtOut := ""
			if tc.includeTLSSecret {
				tlsCrtOut = chainB64
			}

			fakeKubectl := `#!/bin/sh
set -eu
case "$*" in
  *"kustomizations.kustomize.toolkit.fluxcd.io"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"ark-stage-0-cni","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-stage-1-csi-git","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-stage-2-kubevirt","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-stage-3-ark-core","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-tenants","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"lastAppliedRevision":"main@sha1:0123456789abcdef0123456789abcdef01234567","conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-static-infra","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"lastAppliedRevision":"main@sha1:0123456789abcdef0123456789abcdef01234567","conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}}
]}
EOF
    ;;
  *"gitrepositories.source.toolkit.fluxcd.io"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"ark-state-git","namespace":"flux-system","generation":1},"spec":{"url":"https://ark-control-plane.ark-system.svc.cluster.local:8443/internal/git/state.git","secretRef":{"name":"ark-git-internal-token"}},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}],"artifact":{"revision":"main@sha1:0123456789abcdef0123456789abcdef01234567","digest":"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}}}
]}
EOF
    ;;
  *"deployments"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"local-path-provisioner","namespace":"local-path-storage","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1}},
  {"metadata":{"name":"ark-control-plane","namespace":"ark-system","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1}}
]}
EOF
    ;;
  *"pvc"*)
    cat <<'EOF'
{"items":[{"metadata":{"name":"ark-state-git","namespace":"ark-system"},"status":{"phase":"Bound"}}]}
EOF
    ;;
  *"ark-git-internal-token"*)
    case "$*" in
      *"jsonpath={.data.ca\\.crt}"*)
        printf '%s' '` + caB64 + `'
        ;;
      *)
        echo "forbidden full Secret fetch on ark-git-internal-token" >&2
        exit 9
        ;;
    esac
    ;;
  *"ark-control-plane-tls"*)
    case "$*" in
      *"jsonpath={.data.tls\\.crt}"*)
        printf '%s' '` + tlsCrtOut + `'
        ;;
      *)
        echo "forbidden full Secret fetch on ark-control-plane-tls" >&2
        exit 9
        ;;
    esac
    ;;
esac
`
			if err := os.WriteFile(filepath.Join(binDir, "kubectl"), []byte(fakeKubectl), 0o755); err != nil {
				t.Fatalf("WriteFile kubectl: %v", err)
			}

			cmd := exec.Command("bash", filepath.Join(root, "scripts", "capture-flux-bringup.sh"), "--control-plane-tls-endpoint", endpoint, outFile)
			cmd.Env = append(
				os.Environ(),
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"ARK_EXPECTED_GIT_REVISION=main@sha1:0123456789abcdef0123456789abcdef01234567",
				"ARK_CAPTURE_TIMEOUT_SECS=15",
				"ARK_CAPTURE_POLL_SECS=1",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("capture-flux-bringup.sh failed: %v\n%s", err, string(out))
			}

			raw, err := os.ReadFile(outFile)
			if err != nil {
				t.Fatalf("ReadFile captured: %v", err)
			}
			for _, forbidden := range []string{"password", "username", "tls.key", "c2VjcmV0", "30443"} {
				if bytes.Contains(raw, []byte(forbidden)) {
					t.Fatalf("captured JSON leaked or targeted forbidden value %q", forbidden)
				}
			}

			obs, err := BuildBringupTraceFromFluxJSON(raw)
			if err != nil {
				t.Fatalf("BuildBringupTraceFromFluxJSON(captured): %v", err)
			}
			if len(obs) != 12 {
				t.Fatalf("expected 12 conform observations, got %d", len(obs))
			}
			tracePath := filepath.Join(tmp, "captured.ndjson")
			rec, _ := NewFileTraceRecorder(tracePath)
			for _, item := range obs {
				if err := rec.Record(item); err != nil {
					t.Fatalf("Record: %v", err)
				}
			}
			_ = rec.Close()
			conformOut, err := runEverystateConform(
				filepath.Join(root, "specs", "tla", "BootstrapBringup.cfg"),
				tracePath,
				filepath.Join(root, "specs", "tla", "BootstrapBringup.tla"),
			)
			if err != nil {
				t.Fatalf("everystate conform failed: %v", err)
			}
			t.Log(conformOut)
		})
	}
}

func TestBuildBringupTraceGuardsAndNegativeCases(t *testing.T) {
	_, _, chainPEM, keyPEM, caB64, leafB64, chainB64, keyB64 := makeCertChainWithLeafB64(t)
	endpoint, closeSrv := startMockControlPlaneTLSServer(t, chainPEM, keyPEM)
	defer closeSrv()

	t.Run("rejects secret credential or private key leakage", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		snaps[0].Secrets[0].Data["password"] = "c2VjcmV0"
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected snapshot containing password key to fail")
		}

		snapsTLS := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		snapsTLS[4].Secrets[1].Data["tls.key"] = keyB64
		rawTLS, _ := json.Marshal(snapsTLS)
		if _, err := BuildBringupTraceFromFluxJSON(rawTLS); err == nil {
			t.Fatal("expected snapshot containing tls.key to fail")
		}
	})

	t.Run("rejects truncated single snapshot capture", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)[:1]
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected truncated single snapshot capture to fail")
		}
	})

	t.Run("rejects v0.2.1 upgrade missing live presentedLeafCrt", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, false, endpoint)
		snaps[4].TLSProbe = nil
		snaps[5].TLSProbe = nil
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected v0.2.1 upgrade without presentedLeafCrt to fail")
		}
	})

	t.Run("rejects stale observedGeneration", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		snaps[5].Kustomizations[4].Metadata.Generation = 2
		snaps[5].Kustomizations[4].Status.ObservedGeneration = 1
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected stale observedGeneration on ark-tenants to fail")
		}
	})

	t.Run("rejects mismatched expectedGitRevision", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		snaps[4].ExpectedGitRevision = "main@sha1:ffffffffffffffffffffffffffffffffffffffff"
		snaps[5].ExpectedGitRevision = "main@sha1:ffffffffffffffffffffffffffffffffffffffff"
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected mismatched expectedGitRevision to fail")
		}
	})

	t.Run("rejects omitted expectedGitRevision", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		for i := range snaps {
			snaps[i].ExpectedGitRevision = ""
		}
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected omitted expectedGitRevision to fail")
		}
	})

	t.Run("rejects trailing empty or regressed snapshot after convergence", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		snaps = append(snaps, ClusterBringupSnapshot{
			ExpectedGitRevision: snaps[5].ExpectedGitRevision,
		})
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected trailing empty snapshot after convergence to fail")
		}

		regressed := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		regressed[5].Kustomizations = regressed[5].Kustomizations[:4]
		rawReg, _ := json.Marshal(regressed)
		if _, err := BuildBringupTraceFromFluxJSON(rawReg); err == nil {
			t.Fatal("expected final snapshot missing ark-tenants/ark-static-infra to fail")
		}
	})

	t.Run("rejects child Kustomization missing or mismatched lastAppliedRevision", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		snaps[5].Kustomizations[4].Status.LastAppliedRevision = ""
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected ark-tenants missing lastAppliedRevision to fail")
		}

		snapsBad := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		snapsBad[5].Kustomizations[5].Status.LastAppliedRevision = "main@sha1:0000000000000000000000000000000000000000"
		rawBad, _ := json.Marshal(snapsBad)
		if _, err := BuildBringupTraceFromFluxJSON(rawBad); err == nil {
			t.Fatal("expected ark-static-infra mismatched lastAppliedRevision to fail")
		}
	})

	t.Run("rejects tlsProbe pointing at web console NodePort 30443 or wrong endpoint", func(t *testing.T) {
		snaps := buildFullConvergedSnapshots(caB64, leafB64, chainB64, true, endpoint)
		badProbe := *snaps[5].TLSProbe
		badProbe.Endpoint = "192.168.200.72:30443"
		snaps[5].TLSProbe = &badProbe
		raw, _ := json.Marshal(snaps)
		if _, err := BuildBringupTraceFromFluxJSON(raw); err == nil {
			t.Fatal("expected tlsProbe targeting 30443 to fail")
		}
	})

	t.Run("capture script refuses 30443 endpoint and missing expected revision", func(t *testing.T) {
		wd, err := os.Getwd()
		if err != nil {
			t.Fatalf("Getwd: %v", err)
		}
		root, err := FindRepoRoot(wd)
		if err != nil {
			t.Fatalf("FindRepoRoot: %v", err)
		}
		scriptPath := filepath.Join(root, "scripts", "capture-flux-bringup.sh")
		outFile := filepath.Join(t.TempDir(), "out.json")

		cmd30443 := exec.Command("bash", scriptPath, "--control-plane-tls-endpoint", "127.0.0.1:30443", "--expected-git-revision", "main@sha1:abc", outFile)
		if _, err := cmd30443.CombinedOutput(); err == nil {
			t.Fatal("expected capture-flux-bringup.sh to refuse :30443 web console NodePort")
		}

		cmdNoRev := exec.Command("bash", scriptPath, "--control-plane-tls-endpoint", endpoint, outFile)
		cmdNoRev.Env = append(os.Environ(), "ARK_EXPECTED_GIT_REVISION=")
		if _, err := cmdNoRev.CombinedOutput(); err == nil {
			t.Fatal("expected capture-flux-bringup.sh to require non-empty expectedGitRevision")
		}
	})

	t.Run("default capture uses kubectl port-forward to control-plane service 8443", func(t *testing.T) {
		wd, err := os.Getwd()
		if err != nil {
			t.Fatalf("Getwd: %v", err)
		}
		root, err := FindRepoRoot(wd)
		if err != nil {
			t.Fatalf("FindRepoRoot: %v", err)
		}
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "bin")
		_ = os.MkdirAll(binDir, 0o755)
		outFile := filepath.Join(tmp, "pf_captured.json")
		_, mockPort, _ := strings.Cut(endpoint, ":")
		if mockPort == "" {
			t.Fatalf("invalid endpoint %q", endpoint)
		}

		fakeKubectl := `#!/bin/sh
set -eu
case "$*" in
  *"port-forward svc/ark-control-plane :8443"*)
    echo "Forwarding from 127.0.0.1:` + mockPort + ` -> 8443"
    trap 'exit 0' TERM INT
    while true; do sleep 1; done
    ;;
  *"kustomizations.kustomize.toolkit.fluxcd.io"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"ark-stage-0-cni","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-stage-1-csi-git","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-stage-2-kubevirt","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-stage-3-ark-core","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-tenants","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"lastAppliedRevision":"main@sha1:0123456789abcdef0123456789abcdef01234567","conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}},
  {"metadata":{"name":"ark-static-infra","namespace":"flux-system","generation":1},"status":{"observedGeneration":1,"lastAppliedRevision":"main@sha1:0123456789abcdef0123456789abcdef01234567","conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}}
]}
EOF
    ;;
  *"gitrepositories.source.toolkit.fluxcd.io"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"ark-state-git","namespace":"flux-system","generation":1},"spec":{"url":"https://ark-control-plane.ark-system.svc.cluster.local:8443/internal/git/state.git","secretRef":{"name":"ark-git-internal-token"}},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":1}],"artifact":{"revision":"main@sha1:0123456789abcdef0123456789abcdef01234567","digest":"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}}}
]}
EOF
    ;;
  *"deployments"*)
    cat <<'EOF'
{"items":[
  {"metadata":{"name":"local-path-provisioner","namespace":"local-path-storage","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1}},
  {"metadata":{"name":"ark-control-plane","namespace":"ark-system","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1}}
]}
EOF
    ;;
  *"pvc"*)
    cat <<'EOF'
{"items":[{"metadata":{"name":"ark-state-git","namespace":"ark-system"},"status":{"phase":"Bound"}}]}
EOF
    ;;
  *"ark-git-internal-token"*)
    printf '%s' '` + caB64 + `'
    ;;
  *"ark-control-plane-tls"*)
    printf '%s' '` + chainB64 + `'
    ;;
esac
`
		if err := os.WriteFile(filepath.Join(binDir, "kubectl"), []byte(fakeKubectl), 0o755); err != nil {
			t.Fatalf("WriteFile kubectl: %v", err)
		}

		cmd := exec.Command("bash", filepath.Join(root, "scripts", "capture-flux-bringup.sh"), outFile)
		cmd.Env = append(
			os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"ARK_CONTROL_PLANE_TLS_ENDPOINT=",
			"ARK_EXPECTED_GIT_REVISION=main@sha1:0123456789abcdef0123456789abcdef01234567",
			"ARK_CAPTURE_TIMEOUT_SECS=15",
			"ARK_CAPTURE_POLL_SECS=1",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("default port-forward capture failed: %v\n%s", err, string(out))
		}
		raw, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatalf("ReadFile pf_captured: %v", err)
		}
		var snaps []ClusterBringupSnapshot
		if err := json.Unmarshal(raw, &snaps); err != nil || len(snaps) == 0 {
			t.Fatalf("decode pf_captured: err=%v len=%d", err, len(snaps))
		}
		lastProbe := snaps[len(snaps)-1].TLSProbe
		if lastProbe == nil || lastProbe.Endpoint != "ark-control-plane.ark-system.svc.cluster.local:8443" || lastProbe.ProbeTarget != "127.0.0.1:"+mockPort {
			t.Fatalf("unexpected port-forward tlsProbe: %+v", lastProbe)
		}
		if _, err := BuildBringupTraceFromFluxJSON(raw); err != nil {
			t.Fatalf("BuildBringupTraceFromFluxJSON(port-forward capture): %v", err)
		}
	})
}
