package dagverify

import (
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestBuildBringupTraceFromFluxJSONConform(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	snapshots := []FluxBringupSnapshot{
		{ReadyKustomizations: []string{"ark-stage-0-cni"}},
		{ReadyKustomizations: []string{"ark-stage-0-cni", "ark-stage-1-csi-git"}, StorageReady: true},
		{ReadyKustomizations: []string{"ark-stage-0-cni", "ark-stage-1-csi-git", "ark-stage-2-kubevirt"}, StorageReady: true},
		{
			ReadyKustomizations: []string{"ark-stage-0-cni", "ark-stage-1-csi-git", "ark-stage-2-kubevirt", "ark-stage-3-ark-core"},
			ReadyGitRepos:       []string{"ark-state-git"},
			StorageReady:        true,
			PVCBound:            true,
			CoreReady:           true,
			GitCATrusted:        true,
		},
		{
			ReadyKustomizations: []string{"ark-stage-0-cni", "ark-stage-1-csi-git", "ark-stage-2-kubevirt", "ark-stage-3-ark-core", "ark-tenants", "ark-static-infra"},
			ReadyGitRepos:       []string{"ark-state-git"},
			StorageReady:        true,
			PVCBound:            true,
			CoreReady:           true,
			GitCATrusted:        true,
		},
	}
	raw, err := json.Marshal(snapshots)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	obs, err := BuildBringupTraceFromFluxJSON(raw)
	if err != nil {
		t.Fatalf("BuildBringupTraceFromFluxJSON: %v", err)
	}
	if len(obs) != 11 {
		t.Fatalf("expected 11 observations (init + 10 transitions), got %d", len(obs))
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

	badRaw := []byte(`[{"kustomizations":["ark-stage-0-cni","ark-stage-3-ark-core"]}]`)
	if _, err := BuildBringupTraceFromFluxJSON(badRaw); err == nil {
		t.Fatalf("expected out-of-order Flux JSON snapshot to be rejected")
	}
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
