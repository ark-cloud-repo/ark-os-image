package dagverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pinnedControlPlaneImage = "ghcr.io/ark-cloud-repo/ark-control-plane:v0.5.3@sha256:c7145c9a542a8d4f929bfcb65d961b002e8c33cd7babe74c8ba4f8c9f9551519"
const pinnedWebConsoleImage = "ghcr.io/ark-cloud-repo/ark-web-console:v0.5.3@sha256:fddd269b7616dfeabf3fc0ad5361dfb47850caee5677e07e9385c73502efefbd"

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
) (caPEM, leafChainPEM, keyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ark-cluster-ca"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(caNotAfter),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ark-control-plane"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(leafNotAfter),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "ark-control-plane.ark-system.svc.cluster.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(leafKey)
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafChainPEM = append(append([]byte(nil), leafPEM...), caPEM...)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return caPEM, leafChainPEM, keyPEM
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
		wantErr string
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
			oldText: "- --tls-cert=/etc/ark/tls-vol/serving/tls.crt",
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
			name:    "tls-sync uses unsupported alpine image",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- name: tls-sync\n          image: " + pinnedControlPlaneImage,
			newText: "- name: tls-sync\n          image: alpine/k8s:1.32.6",
		},
		{
			name:    "tls-sync missing --tls-sync-only arg",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- --tls-sync-only",
			newText: "- --seed-demo=false",
		},
		{
			name:    "control-plane wrong fsGroup",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "fsGroup: 65532",
			newText: "fsGroup: 0",
		},
		{
			name:    "missing SystemRelease CRD",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "name: systemreleases.ark.cloudos.io",
			newText: "name: othercrds.ark.cloudos.io",
		},
		{
			name:    "SystemRelease CRD missing schema",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "      schema:\n        openAPIV3Schema:\n          type: object\n          properties:\n            spec:\n              type: object\n              x-kubernetes-preserve-unknown-fields: true\n              properties:\n                version:\n                  type: string\n                talosVersion:\n                  type: string\n                kubernetesVersion:\n                  type: string\n                reconcilePolicy:\n                  type: string",
			newText: "      deprecated: false",
		},
		{
			name:    "tls-sync effective-tls mountPath mismatch",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "            - name: effective-tls\n              mountPath: /etc/ark/tls-vol\n      containers:",
			newText: "            - name: effective-tls\n              mountPath: /etc/ark/other-dir\n      containers:",
		},
		{
			name:    "tls-sync outDir equal to emptyDir mount root",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- --tls-out-dir=/etc/ark/tls-vol/serving",
			newText: "- --tls-out-dir=/etc/ark/tls-vol",
		},
		{
			name:    "tls-sync effective-tls readOnly true",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "            - name: effective-tls\n              mountPath: /etc/ark/tls-vol\n      containers:",
			newText: "            - name: effective-tls\n              mountPath: /etc/ark/tls-vol\n              readOnly: true\n      containers:",
		},
		{
			name:    "main container mounts tls-ca",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "            - name: state-git\n              mountPath: /var/lib/ark\n            - name: effective-tls",
			newText: "            - name: state-git\n              mountPath: /var/lib/ark\n            - name: tls-ca\n              mountPath: /var/lib/ark-tls-ca\n            - name: effective-tls",
		},
		{
			name:    "ARK_NODE_IP wrong fieldPath",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "fieldPath: status.hostIP",
			newText: "fieldPath: status.podIP",
		},
		{
			name:    "image mismatch between tls-sync and main container",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- name: tls-sync\n          image: " + pinnedControlPlaneImage,
			newText: "- name: tls-sync\n          image: ghcr.io/ark-cloud-repo/ark-control-plane:v0.4.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{
			name:    "image mismatch between tls-legacy-migrate and main container",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- name: tls-legacy-migrate\n          image: " + pinnedControlPlaneImage,
			newText: "- name: tls-legacy-migrate\n          image: ghcr.io/ark-cloud-repo/ark-control-plane:v0.4.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{
			name:    "tls-legacy-migrate forbidden capability",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: `add: ["CHOWN", "DAC_OVERRIDE", "FOWNER"]`,
			newText: `add: ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SYS_ADMIN"]`,
		},
		{
			name:    "missing ark-tls-ca PVC",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "  name: ark-tls-ca",
			newText: "  name: other-tls-ca",
		},
		{
			name:    "tls-sync pvcDir relative path mismatch with tls-legacy-migrate",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- --tls-secret-dir=/etc/ark/tls-secret\n            - --tls-pvc-dir=/var/lib/ark-tls-ca/tls",
			newText: "- --tls-secret-dir=/etc/ark/tls-secret\n            - --tls-pvc-dir=/var/lib/ark-tls-ca/other",
		},
		{
			name:    "effective-tls volume-relative mismatch with matching absolute path",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "            - name: effective-tls\n              mountPath: /etc/ark/tls-vol\n              readOnly: true",
			newText: "            - name: effective-tls\n              mountPath: /etc/ark\n              readOnly: true",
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
		{
			name:    "web-console mutable latest tag fails",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- name: ark-web-console\n          image: " + pinnedWebConsoleImage,
			newText: "- name: ark-web-console\n          image: ghcr.io/ark-cloud-repo/ark-web-console:latest",
			wantErr: "container ark-web-console image",
		},
		{
			name:    "web-console mutable version tag without digest fails",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- name: ark-web-console\n          image: " + pinnedWebConsoleImage,
			newText: "- name: ark-web-console\n          image: ghcr.io/ark-cloud-repo/ark-web-console:v0.4.0",
			wantErr: "container ark-web-console image",
		},
		{
			name:    "web-console malformed short digest fails",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "- name: ark-web-console\n          image: " + pinnedWebConsoleImage,
			newText: "- name: ark-web-console\n          image: ghcr.io/ark-cloud-repo/ark-web-console:v0.4.0@sha256:deadbeef",
			wantErr: "container ark-web-console image",
		},
		{
			name:    "ark-git-ca-sync RoleBinding extra subject fails",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "  kind: Role\n  name: ark-git-ca-sync\nsubjects:\n  - kind: ServiceAccount\n    name: ark-control-plane\n    namespace: ark-system",
			newText: "  kind: Role\n  name: ark-git-ca-sync\nsubjects:\n  - kind: ServiceAccount\n    name: ark-control-plane\n    namespace: ark-system\n  - kind: ServiceAccount\n    name: extra-subject\n    namespace: ark-system",
			wantErr: "RoleBinding flux-system/ark-git-ca-sync must bind exactly 1 subject, got 2",
		},
		{
			name:    "ark-flux-kustomization-reader RoleBinding extra subject fails",
			relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
			oldText: "  kind: Role\n  name: ark-flux-kustomization-reader\nsubjects:\n  - kind: ServiceAccount\n    name: ark-control-plane\n    namespace: ark-system",
			newText: "  kind: Role\n  name: ark-flux-kustomization-reader\nsubjects:\n  - kind: ServiceAccount\n    name: ark-control-plane\n    namespace: ark-system\n  - kind: ServiceAccount\n    name: extra-subject\n    namespace: ark-system",
			wantErr: "RoleBinding flux-system/ark-flux-kustomization-reader must bind exactly 1 subject, got 2",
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
			err = ValidateBootstrapDAG(tmpRoot)
			if err == nil {
				t.Fatalf("expected ValidateBootstrapDAG to reject mutation %q", tc.name)
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("mutation %q error = %q, want substring %q", tc.name, err.Error(), tc.wantErr)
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

	for _, tc := range []struct {
		name      string
		imageRef  string
		wantError bool
	}{
		{
			name:      "identical digest-only ref pinned across init and main passes",
			imageRef:  "ghcr.io/ark-cloud-repo/ark-control-plane@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			wantError: false,
		},
		{
			name:      "mutable latest tag fails",
			imageRef:  "ghcr.io/ark-cloud-repo/ark-control-plane:latest",
			wantError: true,
		},
		{
			name:      "malformed short digest fails",
			imageRef:  "ghcr.io/ark-cloud-repo/ark-control-plane:v0.4.0@sha256:deadbeef",
			wantError: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpRoot := t.TempDir()
			if err := copyDirTree(filepath.Join(realRoot, "bootstrap"), filepath.Join(tmpRoot, "bootstrap")); err != nil {
				t.Fatalf("copy bootstrap: %v", err)
			}
			if err := copyDirTree(filepath.Join(realRoot, "state-template"), filepath.Join(tmpRoot, "state-template")); err != nil {
				t.Fatalf("copy state-template: %v", err)
			}
			target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
			raw, err := os.ReadFile(target)
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			mutated := strings.ReplaceAll(string(raw), pinnedControlPlaneImage, tc.imageRef)
			if !tc.wantError {
				dsIdx := strings.Index(mutated, "\n---\napiVersion: apps/v1\nkind: DaemonSet\n")
				if dsIdx < 0 {
					t.Fatalf("expected DaemonSet/ark-disk-probe in ark-core.yaml")
				}
				nextDoc := strings.Index(mutated[dsIdx+4:], "\n---\n")
				if nextDoc >= 0 {
					mutated = mutated[:dsIdx] + mutated[dsIdx+4+nextDoc:]
				} else {
					mutated = mutated[:dsIdx]
				}
			}
			if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			err = ValidateBootstrapDAG(tmpRoot)
			if tc.wantError && err == nil {
				t.Fatalf("expected ValidateBootstrapDAG to fail for %s", tc.name)
			}
			if !tc.wantError && err != nil {
				t.Fatalf("expected %s to pass ValidateBootstrapDAG, got %v", tc.name, err)
			}
		})
	}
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

func TestTLSSyncContractAndSystemReleaseCRD(t *testing.T) {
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

	var crdDoc map[string]any
	var fsGroup any
	var migImage, initImage, appImage string
	var initUID, initGID, initNonRoot any
	var appNonRoot, appUID, appGID any
	var syncContainer, appContainer map[string]any
	for _, doc := range docs {
		if doc["kind"] == "CustomResourceDefinition" && nestedString(doc, "metadata", "name") == "systemreleases.ark.cloudos.io" {
			crdDoc = doc
		}
		if doc["kind"] == "Deployment" && nestedString(doc, "metadata", "name") == "ark-control-plane" {
			if sc, ok := nestedMap(doc, "spec", "template", "spec", "securityContext")["fsGroup"]; ok {
				fsGroup = sc
			}
			for _, raw := range nestedSlice(doc, "spec", "template", "spec", "initContainers") {
				if c, ok := raw.(map[string]any); ok {
					switch c["name"] {
					case "tls-legacy-migrate":
						migImage, _ = c["image"].(string)
					case "tls-sync":
						syncContainer = c
						initImage, _ = c["image"].(string)
						if sc, ok := c["securityContext"].(map[string]any); ok {
							initNonRoot = sc["runAsNonRoot"]
							initUID = sc["runAsUser"]
							initGID = sc["runAsGroup"]
						}
					}
				}
			}
			for _, raw := range nestedSlice(doc, "spec", "template", "spec", "containers") {
				if c, ok := raw.(map[string]any); ok && c["name"] == "ark-control-plane" {
					appContainer = c
					appImage, _ = c["image"].(string)
					if sc, ok := c["securityContext"].(map[string]any); ok {
						appNonRoot = sc["runAsNonRoot"]
						appUID = sc["runAsUser"]
						appGID = sc["runAsGroup"]
					}
				}
			}
		}
	}
	if crdDoc == nil {
		t.Fatal("missing SystemRelease CRD in ark-core.yaml")
	}
	relDocs, err := ParseYAMLDocuments(filepath.Join(root, "state-template", "core", "system-release.yaml"))
	if err != nil {
		t.Fatalf("ParseYAMLDocuments system-release.yaml: %v", err)
	}
	if got := relDocs[0]["kind"]; got != nestedString(crdDoc, "spec", "names", "kind") {
		t.Fatalf("SystemRelease kind mismatch: %v vs %v", got, nestedString(crdDoc, "spec", "names", "kind"))
	}
	if !isValidControlPlaneImage(initImage) || migImage != appImage || initImage != appImage {
		t.Fatalf("expected matching pinned immutable control-plane images, got migrate=%q sync=%q main=%q", migImage, initImage, appImage)
	}
	if fsGroup != 65532 || initNonRoot != true || initUID != 65532 || initGID != 65532 {
		t.Fatalf("expected non-root 65532:65532 + fsGroup 65532, got fsGroup=%v nonRoot=%v uid=%v gid=%v", fsGroup, initNonRoot, initUID, initGID)
	}
	if appNonRoot != true || appUID != 65532 || appGID != 65532 {
		t.Fatalf("expected ark-control-plane securityContext 65532:65532, got nonRoot=%v uid=%v gid=%v", appNonRoot, appUID, appGID)
	}

	initMounts := mountMap(syncContainer)
	appMounts := mountMap(appContainer)
	syncArgs, _ := syncContainer["args"].([]any)
	appArgs, _ := appContainer["args"].([]any)
	initOutDir := argValueWithPrefix(syncArgs, "--tls-out-dir=")
	appCertArg := argValueWithPrefix(appArgs, "--tls-cert=")
	appKeyArg := argValueWithPrefix(appArgs, "--tls-key=")
	initOutRel := relativeSubdirPath(initOutDir, initMounts["effective-tls"].mountPath)
	appCertRel := relativeSubdirPath(appCertArg, appMounts["effective-tls"].mountPath)
	appKeyRel := relativeSubdirPath(appKeyArg, appMounts["effective-tls"].mountPath)
	if initOutRel != "serving" || appCertRel != "serving/tls.crt" || appKeyRel != "serving/tls.key" {
		t.Fatalf("unexpected effective-tls relative paths: out=%q cert=%q key=%q", initOutRel, appCertRel, appKeyRel)
	}
	if filepath.ToSlash(filepath.Join(initOutRel, "tls.crt")) != appCertRel || filepath.ToSlash(filepath.Join(initOutRel, "tls.key")) != appKeyRel {
		t.Fatalf("effective-tls relative path mismatch: out=%q cert=%q key=%q", initOutRel, appCertRel, appKeyRel)
	}

	caPEM, chainPEM, keyPEM := mustMakeTestCertChainWindow(t, 365*24*time.Hour, 90*24*time.Hour)
	emptyDirRoot := filepath.Join(t.TempDir(), "tls-vol")
	if err := os.MkdirAll(emptyDirRoot, 0o775); err != nil {
		t.Fatalf("mkdir emptyDirRoot: %v", err)
	}
	servingDir := filepath.Join(emptyDirRoot, filepath.FromSlash(initOutRel))
	if err := os.MkdirAll(servingDir, 0o755); err != nil {
		t.Fatalf("mkdir servingDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(servingDir, "ca.crt"), caPEM, 0o644); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(servingDir, "tls.crt"), chainPEM, 0o644); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(servingDir, "tls.key"), keyPEM, 0o600); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(servingDir, "ca.key")); !os.IsNotExist(err) {
		t.Fatalf("serving dir must not contain ca.key, stat err=%v", err)
	}
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(emptyDirRoot, filepath.FromSlash(appCertRel)),
		filepath.Join(emptyDirRoot, filepath.FromSlash(appKeyRel)),
	)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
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
		doneCh <- conn.(*tls.Conn).Handshake()
	}()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("append caPEM failed")
	}
	clientConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:    roots,
		ServerName: "ark-control-plane.ark-system.svc.cluster.local",
	})
	if err != nil {
		t.Fatalf("tls.Dial failed: %v", err)
	}
	_ = clientConn.Close()
	if sErr := <-doneCh; sErr != nil {
		t.Fatalf("server TLS handshake failed: %v", sErr)
	}
}

func TestV032FluxWebhookReceiverAndRBACContracts(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	realRoot, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	cloneRepo := func(t *testing.T) string {
		t.Helper()
		tmpRoot := t.TempDir()
		if err := copyDirTree(filepath.Join(realRoot, "bootstrap"), filepath.Join(tmpRoot, "bootstrap")); err != nil {
			t.Fatalf("copy bootstrap: %v", err)
		}
		if err := copyDirTree(filepath.Join(realRoot, "state-template"), filepath.Join(tmpRoot, "state-template")); err != nil {
			t.Fatalf("copy state-template: %v", err)
		}
		return tmpRoot
	}

	t.Run("rejects single-target Receiver missing GitRepository/ark-state-git", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "receiver.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"    - apiVersion: source.toolkit.fluxcd.io/v1\n      kind: GitRepository\n      name: ark-state-git\n      namespace: flux-system\n",
			"",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when Receiver drops GitRepository/ark-state-git")
		}
	})

	t.Run("rejects Receiver target with wrong namespace", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "receiver.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"      name: ark-state-git\n      namespace: flux-system",
			"      name: ark-state-git\n      namespace: ark-system",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when Receiver GitRepository namespace is wrong")
		}
	})

	t.Run("rejects Receiver target with wrong apiVersion", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "receiver.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"    - apiVersion: source.toolkit.fluxcd.io/v1\n      kind: GitRepository",
			"    - apiVersion: source.toolkit.fluxcd.io/v1beta2\n      kind: GitRepository",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when Receiver target apiVersion is wrong")
		}
	})

	t.Run("rejects patch verb added to unrestricted kustomizations read rule", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			`    verbs: ["get", "list", "watch"]`,
			`    verbs: ["get", "list", "watch", "patch"]`,
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when unrestricted kustomizations rule adds patch verb")
		}
	})

	t.Run("rejects ark-static-infra in scoped resourceNames", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			`    resourceNames: ["ark-tenants", "ark-storage-infra", "ark-storage-clusters", "ark-plugins"]`,
			`    resourceNames: ["ark-tenants", "ark-storage-infra", "ark-storage-clusters", "ark-plugins", "ark-static-infra"]`,
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when scoped resourceNames includes ark-static-infra")
		}
	})

	t.Run("rejects broad RBAC without resourceNames", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), `    resourceNames: ["ark-state-git"]`+"\n", "", 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when resourceNames is omitted")
		}
	})

	t.Run("rejects missing spec.timeout on state-git Kustomizations", func(t *testing.T) {
		cases := []struct {
			name     string
			oldBlock string
			newBlock string
		}{
			{
				name:     "ark-tenants",
				oldBlock: "  retryInterval: 1m\n  timeout: 5m\n  prune: true\n  wait: false\n  path: ./tenants",
				newBlock: "  retryInterval: 1m\n  prune: true\n  wait: false\n  path: ./tenants",
			},
			{
				name:     "ark-storage-infra",
				oldBlock: "  retryInterval: 1m\n  timeout: 5m\n  prune: true\n  wait: false\n  path: ./storage/infra",
				newBlock: "  retryInterval: 1m\n  prune: true\n  wait: false\n  path: ./storage/infra",
			},
			{
				name:     "ark-storage-clusters",
				oldBlock: "  retryInterval: 15s\n  timeout: 5m\n  prune: true\n  wait: false\n  path: ./storage/clusters",
				newBlock: "  retryInterval: 15s\n  prune: true\n  wait: false\n  path: ./storage/clusters",
			},
			{
				name:     "ark-static-infra",
				oldBlock: "  interval: 24h\n  timeout: 10m\n  prune: false",
				newBlock: "  interval: 24h\n  prune: false",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tmpRoot := cloneRepo(t)
				target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "receiver.yaml")
				raw, err := os.ReadFile(target)
				if err != nil {
					t.Fatalf("ReadFile: %v", err)
				}
				if !strings.Contains(string(raw), tc.oldBlock) {
					t.Fatalf("expected %s block with timeout in receiver.yaml", tc.name)
				}
				mutated := strings.Replace(string(raw), tc.oldBlock, tc.newBlock, 1)
				if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				if err := ValidateBootstrapDAG(tmpRoot); err == nil {
					t.Fatalf("expected ValidateBootstrapDAG failure when %s omits spec.timeout", tc.name)
				}
			})
		}
	})

	t.Run("rejects ark-storage-infra spec.timeout exceeding max or interval", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "receiver.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		oldBlock := "  retryInterval: 1m\n  timeout: 5m\n  prune: true\n  wait: false\n  path: ./storage/infra"
		newBlock := "  retryInterval: 1m\n  timeout: 24h\n  prune: true\n  wait: false\n  path: ./storage/infra"
		if !strings.Contains(string(raw), oldBlock) {
			t.Fatal("expected ark-storage-infra block with timeout in receiver.yaml")
		}
		mutated := strings.Replace(string(raw), oldBlock, newBlock, 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ark-storage-infra sets spec.timeout=24h")
		}
	})
}

func TestPhase6ArkImagesRBACAndNetworkPolicyContracts(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	realRoot, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	cloneRepo := func(t *testing.T) string {
		t.Helper()
		tmpRoot := t.TempDir()
		if err := copyDirTree(filepath.Join(realRoot, "bootstrap"), filepath.Join(tmpRoot, "bootstrap")); err != nil {
			t.Fatalf("copy bootstrap: %v", err)
		}
		if err := copyDirTree(filepath.Join(realRoot, "state-template"), filepath.Join(tmpRoot, "state-template")); err != nil {
			t.Fatalf("copy state-template: %v", err)
		}
		return tmpRoot
	}

	t.Run("rejects Group system:authenticated in allow-tenant-clones", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"  - kind: ServiceAccount\n    name: ark-control-plane\n    namespace: ark-system",
			"  - kind: Group\n    name: system:authenticated\n    apiGroup: rbac.authorization.k8s.io",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when allow-tenant-clones binds Group")
		}
	})

	t.Run("rejects extra tenant ServiceAccount in allow-tenant-clones", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"  - kind: ServiceAccount\n    name: ark-control-plane\n    namespace: ark-system",
			"  - kind: ServiceAccount\n    name: ark-control-plane\n    namespace: ark-system\n  - kind: ServiceAccount\n    name: default\n    namespace: prod-core",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when extra tenant SA is added")
		}
	})

	t.Run("rejects legacy virt-controller SA in allow-tenant-clones", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), "name: kubevirt-controller", "name: virt-controller", 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when legacy virt-controller SA is used")
		}
	})

	t.Run("rejects ark-images default SA in allow-tenant-clones", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"  - kind: ServiceAccount\n    name: default\n    namespace: default",
			"  - kind: ServiceAccount\n    name: default\n    namespace: ark-images",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ark-images default SA is bound")
		}
	})

	t.Run("rejects extra verb on ark-cdi-image-cloner", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), `verbs: ["create"]`, `verbs: ["create", "get"]`, 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when cloner ClusterRole grants get verb")
		}
	})

	t.Run("rejects dropping resourceNames on ark-cdi-ca-reader", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), "    resourceNames: [\"cdi-uploadproxy-signer-bundle\"]\n", "", 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ark-cdi-ca-reader drops resourceNames")
		}
	})

	t.Run("rejects opening egress on ark-images ark-cdi-importer-deny-egress", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), "  egress: []", "  egress:\n    - {}", 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ark-images NetworkPolicy opens egress")
		}
	})

	t.Run("rejects dropping ark-images NetworkPolicy leaving only cdi", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), "  name: ark-cdi-importer-deny-egress\n  namespace: ark-images", "  name: ark-cdi-importer-deny-egress-other\n  namespace: ark-images", 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ark-images NetworkPolicy is missing")
		}
	})

	t.Run("rejects extra matchLabels key on ark-images NetworkPolicy", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), "    matchLabels:\n      cdi.kubevirt.io: importer", "    matchLabels:\n      cdi.kubevirt.io: importer\n      extra-gate: never-present", 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when extra matchLabels key excludes importer pods")
		}
	})

	t.Run("rejects matchExpressions on ark-images NetworkPolicy", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"    matchLabels:\n      cdi.kubevirt.io: importer",
			"    matchLabels:\n      cdi.kubevirt.io: importer\n    matchExpressions:\n      - key: exclude\n        operator: Exists",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when matchExpressions is added to NetworkPolicy")
		}
	})

	t.Run("rejects ClusterRoleBinding on ark-cloudinit-secret-manager", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-2-kubevirt", "ark-images.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := string(raw) + "\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: bad-cloudinit-crb\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: ark-cloudinit-secret-manager\nsubjects:\n  - kind: ServiceAccount\n    name: ark-control-plane\n    namespace: ark-system\n"
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ark-cloudinit-secret-manager is bound via ClusterRoleBinding")
		}
	})
}

func TestPhase6Day2StorageInfraAndDiskProbeContracts(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	realRoot, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	cloneRepo := func(t *testing.T) string {
		t.Helper()
		tmpRoot := t.TempDir()
		for _, sub := range []string{"bootstrap", "state-template", "talos", "imager"} {
			if err := copyDirTree(filepath.Join(realRoot, sub), filepath.Join(tmpRoot, sub)); err != nil {
				t.Fatalf("copy %s: %v", sub, err)
			}
		}
		return tmpRoot
	}

	t.Run("rejects standby HelmRelease placed back in stage-1-csi-git", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-1-csi-git", "adapters", "csi-driver-nfs", "csi-driver-nfs.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := string(raw) + "\n---\napiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: csi-driver-nfs\n  namespace: csi-nfs\nspec:\n  interval: 24h\n  suspend: true\n"
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when standby HelmRelease returns to stage-1-csi-git")
		}
	})

	t.Run("rejects dropping ssa IfNotPresent on StorageClass local-path", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-1-csi-git", "adapters", "local-path", "local-path.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), "    kustomize.toolkit.fluxcd.io/ssa: IfNotPresent\n", "", 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ssa: IfNotPresent is missing")
		}
	})

	t.Run("rejects FlowSchema ark-pvc-create missing patch verb", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), `        - verbs: ["create", "patch"]`, `        - verbs: ["create"]`, 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when FlowSchema/ark-pvc-create omits patch verb")
		}
	})

	t.Run("rejects RoleBinding granting RBAC to ark-disk-probe", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := string(raw) + "\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: bad-probe-rb\n  namespace: ark-system\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: ark-probe-pod-verifier\nsubjects:\n  - kind: ServiceAccount\n    name: ark-disk-probe\n    namespace: ark-system\n"
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when RoleBinding targets ark-disk-probe")
		}
	})

	t.Run("rejects create verb on resourceNames-scoped ark-probe-ca-sync Role", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"    resourceNames: [\"ark-probe-ca\"]\n    verbs: [\"get\", \"update\", \"patch\"]",
			"    resourceNames: [\"ark-probe-ca\"]\n    verbs: [\"get\", \"create\", \"update\", \"patch\"]",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ark-probe-ca-sync adds create verb")
		}
	})

	t.Run("enforces least-privilege migrator HelmRelease delete RBAC", func(t *testing.T) {
		cases := []struct {
			name    string
			oldText string
			newText string
		}{
			{
				name:    "rejects delete verb on local-path-config migrator",
				oldText: "    resourceNames: [\"local-path-config\"]\n    verbs: [\"get\", \"patch\"]",
				newText: "    resourceNames: [\"local-path-config\"]\n    verbs: [\"get\", \"patch\", \"delete\"]",
			},
			{
				name:    "rejects removing resourceNames from csi-nfs migrator",
				oldText: "    resourceNames: [\"csi-driver-nfs\"]\n    verbs: [\"get\", \"patch\", \"delete\"]",
				newText: "    verbs: [\"get\", \"patch\", \"delete\"]",
			},
			{
				name:    "rejects missing delete verb on csi-nfs migrator",
				oldText: "    resourceNames: [\"csi-driver-nfs\"]\n    verbs: [\"get\", \"patch\", \"delete\"]",
				newText: "    resourceNames: [\"csi-driver-nfs\"]\n    verbs: [\"get\", \"patch\"]",
			},
			{
				name:    "rejects extra update verb on rook-ceph migrator",
				oldText: "    resourceNames: [\"rook-ceph\"]\n    verbs: [\"get\", \"patch\", \"delete\"]",
				newText: "    resourceNames: [\"rook-ceph\"]\n    verbs: [\"get\", \"patch\", \"update\", \"delete\"]",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tmpRoot := cloneRepo(t)
				target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
				raw, err := os.ReadFile(target)
				if err != nil {
					t.Fatalf("ReadFile: %v", err)
				}
				content := string(raw)
				if strings.Count(content, tc.oldText) != 1 {
					t.Fatalf("expected exactly 1 occurrence of %q", tc.oldText)
				}
				mutated := strings.Replace(content, tc.oldText, tc.newText, 1)
				if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				if err := ValidateBootstrapDAG(tmpRoot); err == nil {
					t.Fatalf("expected ValidateBootstrapDAG failure for %s", tc.name)
				}
			})
		}
	})

	t.Run("rejects missing or non-Idempotent ConfigMap ark-probe-ca", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(string(raw), "  name: ark-probe-ca\n  namespace: ark-system", "  name: ark-probe-ca-renamed\n  namespace: ark-system", 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when ConfigMap/ark-probe-ca is missing")
		}
	})

	t.Run("rejects DaemonSet ark-disk-probe running pre-v0.4.1 image", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			img  string
		}{
			{
				name: "pre-v0.4.0 single container override",
				img:  "ghcr.io/ark-cloud-repo/ark-control-plane:v0.3.2@sha256:4217278e4eebc6577174f8740bfa8e31630b317663ee10e1ad13b0747b682f0a",
			},
			{
				name: "v0.4.0 lacking --mountinfo-path across all refs",
				img:  "ghcr.io/ark-cloud-repo/ark-control-plane:v0.4.0@sha256:3bcaa9e6a055194342f06edb923822f6f7660f399a2b693c537765eff078a78a",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmpRoot := cloneRepo(t)
				target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
				raw, err := os.ReadFile(target)
				if err != nil {
					t.Fatalf("ReadFile: %v", err)
				}
				content := string(raw)
				mutated := strings.ReplaceAll(content, pinnedControlPlaneImage, tc.img)
				if strings.HasPrefix(tc.name, "pre-v0.4.0") {
					oldDSImg := "- name: ark-disk-probe\n          image: " + pinnedControlPlaneImage
					newDSImg := "- name: ark-disk-probe\n          image: " + tc.img
					if !strings.Contains(content, oldDSImg) {
						t.Fatalf("expected DaemonSet/ark-disk-probe image %q", pinnedControlPlaneImage)
					}
					mutated = strings.Replace(content, oldDSImg, newDSImg, 1)
				}
				if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				if err := ValidateBootstrapDAG(tmpRoot); err == nil {
					t.Fatalf("expected ValidateBootstrapDAG failure for %s", tc.name)
				}
			})
		}
	})

	t.Run("enforces hardened v0.4.1 DaemonSet mounts, mountinfo flag, and ark-system PSA", func(t *testing.T) {
		tmpValid := cloneRepo(t)
		targetValid := filepath.Join(tmpValid, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		baseRaw, err := os.ReadFile(targetValid)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		baseContent := string(baseRaw)
		if got := strings.Count(baseContent, pinnedControlPlaneImage); got != 4 {
			t.Fatalf("expected 4 pinned control-plane image refs (3 control-plane + ark-disk-probe), got %d", got)
		}
		if err := ValidateBootstrapDAG(tmpValid); err != nil {
			t.Fatalf("expected valid v0.4.1 DaemonSet to pass, got %v", err)
		}

		dsIdx := strings.Index(baseContent, "\n---\napiVersion: apps/v1\nkind: DaemonSet\n")
		if dsIdx < 0 {
			t.Fatal("expected DaemonSet/ark-disk-probe document in ark-core.yaml")
		}

		tmpMissingDS := cloneRepo(t)
		targetMissing := filepath.Join(tmpMissingDS, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		if err := os.WriteFile(targetMissing, []byte(baseContent[:dsIdx]), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateBootstrapDAG(tmpMissingDS); err == nil {
			t.Fatal("expected ValidateBootstrapDAG failure when v0.4.1 Deployment omits DaemonSet/ark-disk-probe")
		}

		mutations := []struct {
			name    string
			relFile string
			oldText string
			newText string
			talos   bool
		}{
			{
				name:    "optional ark-probe-ca",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "- name: ark-probe-ca\n          configMap:\n            name: ark-probe-ca",
				newText: "- name: ark-probe-ca\n          configMap:\n            name: ark-probe-ca\n            optional: true",
			},
			{
				name:    "raw /dev hostPath",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "path: /dev/disk",
				newText: "path: /dev",
			},
			{
				name:    "reintroduce host-var with HostToContainer",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - name: host-mountinfo\n              mountPath: /host/mountinfo\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled",
				newText: "            - name: host-var\n              mountPath: /host/var\n              readOnly: true\n              mountPropagation: HostToContainer",
			},
			{
				name:    "reintroduce host-var with None",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "        - name: host-mountinfo\n          hostPath:\n            path: /proc/1/mountinfo\n            type: File",
				newText: "        - name: host-var\n          hostPath:\n            path: /var",
			},
			{
				name:    "host-sys mountPropagation HostToContainer",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - name: host-sys\n              mountPath: /host/sys\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled",
				newText: "            - name: host-sys\n              mountPath: /host/sys\n              readOnly: true\n              mountPropagation: HostToContainer\n              recursiveReadOnly: Enabled",
			},
			{
				name:    "host-mountinfo missing mountPropagation None",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - name: host-mountinfo\n              mountPath: /host/mountinfo\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled",
				newText: "            - name: host-mountinfo\n              mountPath: /host/mountinfo\n              readOnly: true\n              recursiveReadOnly: Enabled",
			},
			{
				name:    "host-sys missing recursiveReadOnly Enabled",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - name: host-sys\n              mountPath: /host/sys\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled",
				newText: "            - name: host-sys\n              mountPath: /host/sys\n              readOnly: true\n              mountPropagation: None",
			},
			{
				name:    "host-mountinfo recursiveReadOnly IfPossible",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - name: host-mountinfo\n              mountPath: /host/mountinfo\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled",
				newText: "            - name: host-mountinfo\n              mountPath: /host/mountinfo\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: IfPossible",
			},
			{
				name:    "omit --mountinfo-path arg",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - --mountinfo-path=/host/mountinfo\n",
				newText: "",
			},
			{
				name:    "host-mountinfo path /proc instead of /proc/1/mountinfo",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            path: /proc/1/mountinfo\n            type: File",
				newText: "            path: /proc",
			},
			{
				name:    "host-mountinfo omits type File",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            path: /proc/1/mountinfo\n            type: File",
				newText: "            path: /proc/1/mountinfo",
			},
			{
				name:    "ark-system missing enforce privileged",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "  name: ark-system\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: privileged",
				newText: "  name: ark-system\n  labels:\n    ark.cloudos.io/managed: \"true\"",
			},
			{
				name:    "ark-system wrong audit label",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "  name: ark-system\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: privileged\n    pod-security.kubernetes.io/audit: baseline",
				newText: "  name: ark-system\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: privileged\n    pod-security.kubernetes.io/audit: privileged",
			},
			{
				name:    "ark-system wrong warn label",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "  name: ark-system\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: privileged\n    pod-security.kubernetes.io/audit: baseline\n    pod-security.kubernetes.io/warn: baseline",
				newText: "  name: ark-system\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: privileged\n    pod-security.kubernetes.io/audit: baseline\n    pod-security.kubernetes.io/warn: privileged",
			},
			{
				name:    "ark-system missing prune disabled",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "  name: ark-system\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: privileged\n    pod-security.kubernetes.io/audit: baseline\n    pod-security.kubernetes.io/warn: baseline\n  annotations:\n    kustomize.toolkit.fluxcd.io/prune: disabled",
				newText: "  name: ark-system\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: privileged\n    pod-security.kubernetes.io/audit: baseline\n    pod-security.kubernetes.io/warn: baseline",
			},
			{
				name:    "talos all-in-one ark-system missing enforce privileged",
				relFile: filepath.Join("talos", "all-in-one.yaml"),
				oldText: "            pod-security.kubernetes.io/enforce: privileged\n",
				newText: "",
				talos:   true,
			},
			{
				name:    "talos controlplane ark-system missing enforce privileged",
				relFile: filepath.Join("talos", "controlplane.yaml"),
				oldText: "            pod-security.kubernetes.io/enforce: privileged\n",
				newText: "",
				talos:   true,
			},
			{
				name:    "duplicate host-sys mount before valid entry",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - name: host-sys\n              mountPath: /host/sys\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled",
				newText: "            - name: host-sys\n              mountPath: /other\n              readOnly: false\n            - name: host-sys\n              mountPath: /host/sys\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled",
			},
			{
				name:    "duplicate host-mountinfo mount after valid entry",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - name: host-mountinfo\n              mountPath: /host/mountinfo\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled",
				newText: "            - name: host-mountinfo\n              mountPath: /host/mountinfo\n              readOnly: true\n              mountPropagation: None\n              recursiveReadOnly: Enabled\n            - name: host-mountinfo\n              mountPath: /other-mi\n              readOnly: false",
			},
			{
				name:    "append single-dash -mountinfo-path override",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - --mountinfo-path=/host/mountinfo",
				newText: "            - --mountinfo-path=/host/mountinfo\n            - -mountinfo-path=/proc/self/mountinfo",
			},
			{
				name:    "append separated --mountinfo-path override",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - --mountinfo-path=/host/mountinfo",
				newText: "            - --mountinfo-path=/host/mountinfo\n            - --mountinfo-path\n            - /proc/self/mountinfo",
			},
			{
				name:    "insert double-dash before --mountinfo-path",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - --mountinfo-path=/host/mountinfo",
				newText: "            - --\n            - --mountinfo-path=/host/mountinfo",
			},
			{
				name:    "insert positional arg before --mountinfo-path",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "            - --mountinfo-path=/host/mountinfo",
				newText: "            - positional\n            - --mountinfo-path=/host/mountinfo",
			},
			{
				name:    "inject flag override in command",
				relFile: filepath.Join("bootstrap", "stage-3-ark-core", "ark-core.yaml"),
				oldText: "          command: [\"/ark-disk-probe\"]",
				newText: "          command: [\"/ark-disk-probe\", \"-mountinfo-path=/proc/self/mountinfo\"]",
			},
		}

		for _, tc := range mutations {
			t.Run(tc.name, func(t *testing.T) {
				tmpRoot := cloneRepo(t)
				target := filepath.Join(tmpRoot, tc.relFile)
				raw, err := os.ReadFile(target)
				if err != nil {
					t.Fatalf("ReadFile: %v", err)
				}
				content := string(raw)
				if !strings.Contains(content, tc.oldText) {
					t.Fatalf("fixture %s missing expected text for %s", tc.relFile, tc.name)
				}
				mutated := strings.Replace(content, tc.oldText, tc.newText, 1)
				if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				if tc.talos {
					if err := ValidateTalosConfigs(tmpRoot); err == nil {
						t.Fatalf("expected ValidateTalosConfigs failure for %s", tc.name)
					}
					return
				}
				if err := ValidateBootstrapDAG(tmpRoot); err == nil {
					t.Fatalf("expected ValidateBootstrapDAG failure for %s", tc.name)
				}
			})
		}
	})

	t.Run("rejects enabling kubernetesTalosAPIAccess on talos worker config", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "talos", "worker.yaml")
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		mutated := strings.Replace(
			string(raw),
			"    hostDNS:\n      enabled: true\n      forwardKubeDNSToHost: true",
			"    hostDNS:\n      enabled: true\n      forwardKubeDNSToHost: true\n    kubernetesTalosAPIAccess:\n      enabled: true",
			1,
		)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := ValidateTalosConfigs(tmpRoot); err == nil {
			t.Fatal("expected ValidateTalosConfigs failure when worker.yaml enables kubernetesTalosAPIAccess")
		}
	})
}
