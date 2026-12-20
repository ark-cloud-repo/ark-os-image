package dagverify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase7PluginHarnessAndKataNegativeMutations(t *testing.T) {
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

	t.Run("rejects privileged PSA on ark-plugins", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, _ := os.ReadFile(target)
		mutated := strings.Replace(
			string(raw),
			"name: ark-plugins\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: baseline",
			"name: ark-plugins\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: privileged",
			1,
		)
		_ = os.WriteFile(target, []byte(mutated), 0o644)
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected failure on privileged PSA for ark-plugins")
		}
	})

	t.Run("rejects missing prune disabled on ark-plugins", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, _ := os.ReadFile(target)
		mutated := strings.Replace(
			string(raw),
			"name: ark-plugins\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: baseline\n    pod-security.kubernetes.io/audit: baseline\n    pod-security.kubernetes.io/warn: baseline\n  annotations:\n    kustomize.toolkit.fluxcd.io/prune: disabled",
			"name: ark-plugins\n  labels:\n    ark.cloudos.io/managed: \"true\"\n    pod-security.kubernetes.io/enforce: baseline\n    pod-security.kubernetes.io/audit: baseline\n    pod-security.kubernetes.io/warn: baseline",
			1,
		)
		_ = os.WriteFile(target, []byte(mutated), 0o644)
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected failure on missing prune: disabled for ark-plugins")
		}
	})

	t.Run("rejects non-OCI HelmRepository ark-official-plugins", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, _ := os.ReadFile(target)
		mutated := strings.Replace(string(raw), "  type: oci\n  interval: 24h\n  url: oci://ghcr.io/ark-cloud-repo/charts", "  type: default\n  interval: 24h\n  url: https://ghcr.io/ark-cloud-repo/charts", 1)
		_ = os.WriteFile(target, []byte(mutated), 0o644)
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected failure on non-OCI HelmRepository")
		}
	})

	t.Run("rejects wait true on Kustomization ark-plugins", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "receiver.yaml")
		raw, _ := os.ReadFile(target)
		mutated := strings.Replace(string(raw), "  prune: true\n  wait: false\n  path: ./plugins", "  prune: true\n  wait: true\n  path: ./plugins", 1)
		_ = os.WriteFile(target, []byte(mutated), 0o644)
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected failure on wait: true for ark-plugins")
		}
	})

	t.Run("rejects wildcard verb on ark-plugins-manager Role", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "bootstrap", "stage-3-ark-core", "ark-core.yaml")
		raw, _ := os.ReadFile(target)
		mutated := strings.Replace(string(raw), "resources: [\"pods\", \"services\"]\n    verbs: [\"get\", \"list\", \"watch\"]", "resources: [\"pods\", \"services\"]\n    verbs: [\"*\"]", 1)
		_ = os.WriteFile(target, []byte(mutated), 0o644)
		if err := ValidateBootstrapDAG(tmpRoot); err == nil {
			t.Fatal("expected failure on wildcard verb for ark-plugins-manager")
		}
	})

	t.Run("rejects missing kata-containers extension in talos-profile", func(t *testing.T) {
		tmpRoot := cloneRepo(t)
		target := filepath.Join(tmpRoot, "imager", "talos-profile.yaml")
		raw, _ := os.ReadFile(target)
		mutated := strings.Replace(string(raw), "      - siderolabs/kata-containers\n", "", 1)
		_ = os.WriteFile(target, []byte(mutated), 0o644)
		if err := ValidateTalosConfigs(tmpRoot); err == nil {
			t.Fatal("expected failure on missing siderolabs/kata-containers")
		}
	})
}
