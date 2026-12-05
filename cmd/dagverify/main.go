package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ark-cloud-os/ark-os-image/pkg/dagverify"
)

func main() {
	fluxObsPath := flag.String("flux-observations", "", "path to captured real ClusterBringupSnapshot JSON array")
	flag.Parse()

	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd: %v\n", err)
		os.Exit(1)
	}
	root, err := dagverify.FindRepoRoot(wd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "find repo root: %v\n", err)
		os.Exit(1)
	}

	files, err := dagverify.ValidateAllYAML(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "yaml validation failed: %v\n", err)
		os.Exit(1)
	}
	if err := dagverify.ValidateTalosConfigs(root); err != nil {
		fmt.Fprintf(os.Stderr, "talos validation failed: %v\n", err)
		os.Exit(1)
	}
	if err := dagverify.ValidateBootstrapDAG(root); err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap dag validation failed: %v\n", err)
		os.Exit(1)
	}

	tlaPath, cfgPath, err := dagverify.FindPlanningTLAPaths(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "find tla spec failed: %v\n", err)
		os.Exit(1)
	}

	tmpDir, err := os.MkdirTemp("", "ark-dagverify-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	bringupTLA := filepath.Join(root, "specs", "tla", "BootstrapBringup.tla")
	bringupCfg := filepath.Join(root, "specs", "tla", "BootstrapBringup.cfg")
	bringupTracePath := filepath.Join(tmpDir, "bootstrap_bringup.ndjson")
	var bringupOut string
	if *fluxObsPath != "" {
		bringupOut, err = dagverify.RunBringupConformanceFromFluxFile(root, *fluxObsPath, bringupTLA, bringupCfg, bringupTracePath)
	} else {
		bringupOut, err = dagverify.RunBringupConformanceFromManifests(root, bringupTLA, bringupCfg, bringupTracePath)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "bringup conformance check failed: %v\n", err)
		os.Exit(1)
	}

	tracePath := filepath.Join(tmpDir, "bootstrap_dag.ndjson")
	out, err := dagverify.RunConformanceSequence(tlaPath, cfgPath, tracePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "conformance check failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Verified %d YAML files, Talos configs, Bootstrap DAG invariants, BootstrapBringup conform, and BootstrapDAG conform:\n%s\n%s", len(files), bringupOut, out)
}
