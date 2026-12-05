package dagverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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

func mustMakeTestCertChainWindow(
	t *testing.T,
	caNotAfter time.Duration,
	leafNotAfter time.Duration,
) (caPEM, caKeyPEM, leafChainPEM, keyPEM []byte, caB64, tlsB64 string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	now := time.Now().UTC()
	caNotBefore := now.Add(-1 * time.Hour)
	if caNotAfter < 0 {
		caNotBefore = now.Add(caNotAfter - 24*time.Hour)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ark-cluster-ca"},
		NotBefore:             caNotBefore,
		NotAfter:              now.Add(caNotAfter),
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
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey CA: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	leafNotBefore := now.Add(-1 * time.Hour)
	if leafNotAfter < 0 {
		leafNotBefore = now.Add(leafNotAfter - 24*time.Hour)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ark-control-plane"},
		NotBefore:             leafNotBefore,
		NotAfter:              now.Add(leafNotAfter),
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
	caKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafChainPEM = append(append([]byte(nil), leafPEM...), caPEM...)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	caB64 = base64.StdEncoding.EncodeToString(caPEM)
	tlsB64 = base64.StdEncoding.EncodeToString(leafChainPEM)
	return caPEM, caKeyPEM, leafChainPEM, keyPEM, caB64, tlsB64
}

func mustMakeTestCertChainB64(t *testing.T) (caPEM []byte, leafChainPEM []byte, keyPEM []byte, caB64 string, tlsB64 string) {
	caPEM, _, leafChainPEM, keyPEM, caB64, tlsB64 = mustMakeTestCertChainWindow(t, 365*24*time.Hour, 90*24*time.Hour)
	return caPEM, leafChainPEM, keyPEM, caB64, tlsB64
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
			name:    "tls-sync uses unsupported v1.34 kubectl image",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "image: alpine/k8s:1.32.6",
			newText: "image: alpine/k8s:1.34.13",
		},
		{
			name:    "missing ark-flux-kustomization-reader role",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "name: ark-flux-kustomization-reader",
			newText: "name: other-ks-reader",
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
if [ -f "$STATE_DIR/force_error" ]; then
  cat "$STATE_DIR/force_error" >&2
  exit 1
fi
if [ "$1" = "-n" ] && [ "$2" = "flux-system" ] && [ "$3" = "get" ] && [ "$4" = "secret" ] && [ "$5" = "ark-git-internal-token" ]; then
  if [ ! -f "$STATE_DIR/secret_exists" ]; then
    echo 'Error from server (NotFound): secrets "ark-git-internal-token" not found' >&2
    exit 1
  fi
  if [ "${6:-}" = "-o" ] && [ "${7:-}" = "jsonpath={.data.ca\\.crt}" ]; then
    if [ -f "$STATE_DIR/ca.b64" ]; then
      cat "$STATE_DIR/ca.b64"
    fi
    exit 0
  fi
  exit 0
fi
if [ "$1" = "-n" ] && [ "$2" = "flux-system" ] && [ "$3" = "patch" ] && [ "$4" = "secret" ] && [ "$5" = "ark-git-internal-token" ]; then
  if [ ! -f "$STATE_DIR/secret_exists" ]; then
    echo 'Error from server (NotFound): secrets "ark-git-internal-token" not found' >&2
    exit 1
  fi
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

	runSyncExpectErr := func(t *testing.T, secDir, pvcDir, outDir, fakeState string) (string, error) {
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
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	runSync := func(t *testing.T, secDir, pvcDir, outDir, fakeState string) {
		t.Helper()
		if out, err := runSyncExpectErr(t, secDir, pvcDir, outDir, fakeState); err != nil {
			t.Fatalf("tls-sync script failed: %v\n%s", err, out)
		}
	}

	verifyChain := func(t *testing.T, crtPath, keyPath, caPath string) *x509.Certificate {
		t.Helper()
		caRaw, err := os.ReadFile(caPath)
		if err != nil {
			t.Fatalf("ReadFile ca: %v", err)
		}
		crtRaw, err := os.ReadFile(crtPath)
		if err != nil {
			t.Fatalf("ReadFile crt: %v", err)
		}
		keyRaw, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatalf("ReadFile key: %v", err)
		}
		if _, err := tls.X509KeyPair(crtRaw, keyRaw); err != nil {
			t.Fatalf("X509KeyPair mismatch: %v", err)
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
		if !leafCert.NotAfter.After(time.Now().Add(30 * 24 * time.Hour)) {
			t.Fatalf("leaf cert expires too soon: %s", leafCert.NotAfter)
		}
		roots := x509.NewCertPool()
		roots.AddCert(caCert)
		if _, err := leafCert.Verify(x509.VerifyOptions{
			DNSName: "ark-control-plane.ark-system.svc.cluster.local",
			Roots:   roots,
		}); err != nil {
			t.Fatalf("leaf verify against synced ca.crt failed: %v", err)
		}
		return leafCert
	}

	caPEM, caKeyPEM, chainPEM, keyPEM, wantCAB64, _ := mustMakeTestCertChainWindow(t, 365*24*time.Hour, 90*24*time.Hour)

	t.Run("fresh install uses installer secret including ca.key and syncs Flux CA", func(t *testing.T) {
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
		_ = os.WriteFile(filepath.Join(secDir, "ca.key"), caKeyPEM, 0o600)

		runSync(t, secDir, pvcDir, outDir, fakeState)
		verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"), filepath.Join(outDir, "ca.crt"))
		if _, err := os.Stat(filepath.Join(pvcDir, "ca.key")); err != nil {
			t.Fatalf("expected ca.key persisted to PVC for future leaf renewals: %v", err)
		}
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
		verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"), filepath.Join(outDir, "ca.crt"))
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

	t.Run("near-expiry and expired PVC WITH ca.key renew leaf under same CA", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			leafValidity time.Duration
		}{
			{name: "near_expiry_5d", leafValidity: 5 * 24 * time.Hour},
			{name: "expired_2d_ago", leafValidity: -48 * time.Hour},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				secDir := filepath.Join(tmp, "missing-sec")
				pvcDir := filepath.Join(tmp, "pvc")
				outDir := filepath.Join(tmp, "out")
				fakeState := filepath.Join(tmp, "fake")
				_ = os.MkdirAll(pvcDir, 0o755)
				_ = os.MkdirAll(fakeState, 0o755)
				_ = os.WriteFile(filepath.Join(fakeState, "secret_exists"), []byte("1"), 0o600)

				curCAPEM, curCAKeyPEM, oldChainPEM, oldKeyPEM, curCAB64, _ := mustMakeTestCertChainWindow(t, 365*24*time.Hour, tc.leafValidity)
				_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), curCAPEM, 0o644)
				_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), curCAKeyPEM, 0o600)
				_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), oldChainPEM, 0o644)
				_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), oldKeyPEM, 0o600)
				_ = os.WriteFile(filepath.Join(fakeState, "ca.b64"), []byte(curCAB64), 0o600)

				runSync(t, secDir, pvcDir, outDir, fakeState)
				leaf := verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"), filepath.Join(outDir, "ca.crt"))
				gotCA, _ := os.ReadFile(filepath.Join(outDir, "ca.crt"))
				if string(gotCA) != string(curCAPEM) {
					t.Fatal("expected leaf renewal to preserve existing valid cluster CA")
				}
				if leaf.SerialNumber.Cmp(big.NewInt(2)) == 0 {
					t.Fatal("expected newly generated leaf serial instead of stale leaf")
				}
			})
		}
	})

	t.Run("expired legacy PVC WITHOUT ca.key rotates fresh CA and syncs Flux secret", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "missing-sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		fakeState := filepath.Join(tmp, "fake")
		_ = os.MkdirAll(pvcDir, 0o755)
		_ = os.MkdirAll(fakeState, 0o755)
		_ = os.WriteFile(filepath.Join(fakeState, "secret_exists"), []byte("1"), 0o600)

		oldCAPEM, _, oldChainPEM, oldKeyPEM, oldCAB64, _ := mustMakeTestCertChainWindow(t, 365*24*time.Hour, -24*time.Hour)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), oldCAPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), oldChainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), oldKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(fakeState, "ca.b64"), []byte(oldCAB64), 0o600)

		runSync(t, secDir, pvcDir, outDir, fakeState)
		verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"), filepath.Join(outDir, "ca.crt"))
		gotB64Raw, _ := os.ReadFile(filepath.Join(fakeState, "ca.b64"))
		if strings.TrimSpace(string(gotB64Raw)) == oldCAB64 {
			t.Fatal("expected rotated CA to patch new ca.crt into flux-system/ark-git-internal-token")
		}
		decodedCA, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(gotB64Raw)))
		if err != nil {
			t.Fatalf("decode patched ca.crt: %v", err)
		}
		wantCA, _ := os.ReadFile(filepath.Join(outDir, "ca.crt"))
		if string(decodedCA) != string(wantCA) {
			t.Fatal("patched Flux ca.crt does not match rotated CA")
		}
	})

	t.Run("fresh install expired secret renews leaf and restart keeps PVC leaf", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		fakeState := filepath.Join(tmp, "fake")
		_ = os.MkdirAll(secDir, 0o755)
		_ = os.MkdirAll(fakeState, 0o755)
		_ = os.WriteFile(filepath.Join(fakeState, "secret_exists"), []byte("1"), 0o600)

		instCA, instCAKey, expChain, expKey, instCAB64, _ := mustMakeTestCertChainWindow(t, 365*24*time.Hour, -12*time.Hour)
		_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), expChain, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "tls.key"), expKey, 0o600)
		_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), instCA, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "ca.key"), instCAKey, 0o600)

		runSync(t, secDir, pvcDir, outDir, fakeState)
		firstLeaf := verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"), filepath.Join(outDir, "ca.crt"))
		gotB64, _ := os.ReadFile(filepath.Join(fakeState, "ca.b64"))
		if strings.TrimSpace(string(gotB64)) != instCAB64 {
			t.Fatal("expected fresh install leaf renewal to preserve installer CA")
		}

		runSync(t, secDir, pvcDir, outDir, fakeState)
		secondLeaf := verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"), filepath.Join(outDir, "ca.crt"))
		if secondLeaf.SerialNumber.Cmp(firstLeaf.SerialNumber) != 0 {
			t.Fatal("expected subsequent restart to keep renewed PVC leaf instead of copying stale Secret")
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
		verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"), filepath.Join(outDir, "ca.crt"))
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

	t.Run("kubectl NotFound succeeds cleanly while Forbidden fails loudly", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		fakeState := filepath.Join(tmp, "fake")
		_ = os.MkdirAll(secDir, 0o755)
		_ = os.MkdirAll(fakeState, 0o755)
		_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "tls.key"), keyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "ca.key"), caKeyPEM, 0o600)

		runSync(t, secDir, pvcDir, outDir, fakeState)
		verifyChain(t, filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"), filepath.Join(outDir, "ca.crt"))

		_ = os.WriteFile(filepath.Join(fakeState, "force_error"), []byte("Error from server (Forbidden): secrets \"ark-git-internal-token\" is forbidden\n"), 0o600)
		if out, err := runSyncExpectErr(t, secDir, pvcDir, outDir, fakeState); err == nil {
			t.Fatalf("expected Forbidden kubectl error to fail tls-sync instead of skipping, out=%s", out)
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

func TestTLSSyncLeafKeyOwnershipAndControlPlaneTLSListener(t *testing.T) {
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
	var initUID any
	var appNonRoot any
	var appUID any
	var appGID any
	for _, doc := range docs {
		if doc["kind"] == "Deployment" && nestedString(doc, "metadata", "name") == "ark-control-plane" {
			for _, raw := range nestedSlice(doc, "spec", "template", "spec", "initContainers") {
				if c, ok := raw.(map[string]any); ok && c["name"] == "tls-sync" {
					if sc, ok := c["securityContext"].(map[string]any); ok {
						initUID = sc["runAsUser"]
					}
					if cmdSlice, ok := c["command"].([]any); ok && len(cmdSlice) >= 4 {
						script, _ = cmdSlice[3].(string)
					}
				}
			}
			for _, raw := range nestedSlice(doc, "spec", "template", "spec", "containers") {
				if c, ok := raw.(map[string]any); ok && c["name"] == "ark-control-plane" {
					if sc, ok := c["securityContext"].(map[string]any); ok {
						appNonRoot = sc["runAsNonRoot"]
						appUID = sc["runAsUser"]
						appGID = sc["runAsGroup"]
					}
				}
			}
		}
	}
	if strings.TrimSpace(script) == "" {
		t.Fatal("failed to extract tls-sync script")
	}
	if initUID != 0 {
		t.Fatalf("expected tls-sync initContainer securityContext.runAsUser=0, got %v", initUID)
	}
	if appNonRoot != true || appUID != 65532 || appGID != 65532 {
		t.Fatalf("expected ark-control-plane securityContext runAsNonRoot=true 65532:65532, got nonRoot=%v uid=%v gid=%v", appNonRoot, appUID, appGID)
	}

	tmp := t.TempDir()
	secDir := filepath.Join(tmp, "sec")
	pvcDir := filepath.Join(tmp, "pvc")
	outDir := filepath.Join(tmp, "out")
	binDir := filepath.Join(tmp, "bin")
	chownLog := filepath.Join(tmp, "chown.log")
	_ = os.MkdirAll(secDir, 0o755)
	_ = os.MkdirAll(binDir, 0o755)

	caPEM, caKeyPEM, chainPEM, keyPEM, _, _ := mustMakeTestCertChainWindow(t, 365*24*time.Hour, 90*24*time.Hour)
	_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), chainPEM, 0o644)
	_ = os.WriteFile(filepath.Join(secDir, "tls.key"), keyPEM, 0o600)
	_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caPEM, 0o644)
	_ = os.WriteFile(filepath.Join(secDir, "ca.key"), caKeyPEM, 0o600)

	fakeKubectl := "#!/bin/sh\nset -eu\nexit 0\n"
	fakeID := "#!/bin/sh\nset -eu\necho 0\n"
	fakeChown := "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> \"${FAKE_CHOWN_LOG:?}\"\n"
	_ = os.WriteFile(filepath.Join(binDir, "kubectl"), []byte(fakeKubectl), 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "id"), []byte(fakeID), 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "chown"), []byte(fakeChown), 0o755)

	cmd := exec.Command("/bin/sh", "-eu", "-c", script)
	cmd.Env = append(
		os.Environ(),
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"ARK_TLS_SECRET_DIR="+secDir,
		"ARK_PVC_TLS_DIR="+pvcDir,
		"ARK_OUT_TLS_DIR="+outDir,
		"FAKE_CHOWN_LOG="+chownLog,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("tls-sync failed: %v\n%s", err, string(out))
	}

	chownRaw, err := os.ReadFile(chownLog)
	if err != nil {
		t.Fatalf("read chown log: %v", err)
	}
	wantChown := "65532:65532 " + filepath.Join(outDir, "tls.key")
	if strings.TrimSpace(string(chownRaw)) != wantChown {
		t.Fatalf("expected chown %q, got %q", wantChown, strings.TrimSpace(string(chownRaw)))
	}
	if _, err := os.Stat(filepath.Join(outDir, "ca.key")); !os.IsNotExist(err) {
		t.Fatalf("ca.key must never be copied to effective effective-tls output dir, err=%v", err)
	}

	pvcInfo, err := os.Stat(pvcDir)
	if err != nil || pvcInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected pvcDir 0700, got %v err=%v", pvcInfo.Mode().Perm(), err)
	}
	caKeyInfo, err := os.Stat(filepath.Join(pvcDir, "ca.key"))
	if err != nil || caKeyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected ca.key 0600, got %v err=%v", caKeyInfo.Mode().Perm(), err)
	}
	outKeyInfo, err := os.Stat(filepath.Join(outDir, "tls.key"))
	if err != nil || outKeyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected output tls.key 0600, got %v err=%v", outKeyInfo.Mode().Perm(), err)
	}
	outCrtInfo, err := os.Stat(filepath.Join(outDir, "tls.crt"))
	if err != nil || outCrtInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected output tls.crt 0644, got %v err=%v", outCrtInfo.Mode().Perm(), err)
	}

	cert, err := tls.LoadX509KeyPair(filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"))
	if err != nil {
		t.Fatalf("LoadX509KeyPair from effective-tls: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	doneCh := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			doneCh <- aErr
			return
		}
		defer func() { _ = conn.Close() }()
		if hErr := conn.(*tls.Conn).Handshake(); hErr != nil {
			doneCh <- hErr
			return
		}
		doneCh <- nil
	}()

	caOutRaw, _ := os.ReadFile(filepath.Join(outDir, "ca.crt"))
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caOutRaw) {
		t.Fatal("append ca.crt failed")
	}
	clientConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:    roots,
		ServerName: "ark-control-plane.ark-system.svc.cluster.local",
	})
	if err != nil {
		t.Fatalf("tls.Dial with synced CA failed: %v", err)
	}
	_ = clientConn.Close()
	if sErr := <-doneCh; sErr != nil {
		t.Fatalf("server TLS handshake failed: %v", sErr)
	}
}
