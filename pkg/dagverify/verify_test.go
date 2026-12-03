package dagverify

import (
	"os"
	"path/filepath"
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
