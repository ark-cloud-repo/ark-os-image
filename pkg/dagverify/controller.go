package dagverify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

const (
	StagePending = "Pending"
	StageHealthy = "Healthy"
)

type Observation struct {
	Action string         `json:"action,omitempty"`
	Params any            `json:"params,omitempty"`
	State  map[string]any `json:"state,omitempty"`
}

type TraceRecorder struct {
	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
}

func NewFileTraceRecorder(path string) (*TraceRecorder, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &TraceRecorder{w: f, closer: f}, nil
}

func (r *TraceRecorder) Record(obs Observation) error {
	if r == nil || r.w == nil {
		return nil
	}
	line, err := json.Marshal(obs)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err = r.w.Write(line)
	return err
}

func (r *TraceRecorder) Close() error {
	if r == nil || r.closer == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closer.Close()
}

type DAGController struct {
	stages              [4]string
	systemRelease       int
	reconciledRelease   int
	infraReconcileCount int
	tenantPendingPaths  int
	maxRelease          int
	recorder            *TraceRecorder
}

func NewDAGController(maxRelease int, recorder *TraceRecorder) *DAGController {
	return &DAGController{
		stages:            [4]string{StagePending, StagePending, StagePending, StagePending},
		systemRelease:     1,
		reconciledRelease: 1,
		maxRelease:        maxRelease,
		recorder:          recorder,
	}
}

func (c *DAGController) RecordInitialState() error {
	return c.recorder.Record(Observation{
		State: c.snapshot(),
	})
}

func (c *DAGController) PromoteStage(stage int) error {
	if stage < 0 || stage > 3 {
		return fmt.Errorf("invalid stage index: %d", stage)
	}
	if c.stages[stage] != StagePending {
		return fmt.Errorf("stage %d is already %s", stage, c.stages[stage])
	}
	if stage > 0 && c.stages[stage-1] != StageHealthy {
		return fmt.Errorf("cannot promote stage %d while stage %d is %s", stage, stage-1, c.stages[stage-1])
	}
	c.stages[stage] = StageHealthy
	return c.recorder.Record(Observation{
		Action: "PromoteStage",
		Params: []int{stage},
		State:  c.snapshot(),
	})
}

func (c *DAGController) BumpSystemRelease() error {
	if c.stages[3] != StageHealthy {
		return fmt.Errorf("cannot bump system release while stage 3 is %s", c.stages[3])
	}
	if c.systemRelease >= c.maxRelease {
		return fmt.Errorf("system release %d reached max release %d", c.systemRelease, c.maxRelease)
	}
	c.systemRelease++
	return c.recorder.Record(Observation{
		Action: "BumpSystemRelease",
		State:  c.snapshot(),
	})
}

func (c *DAGController) ReconcileStaticInfra() error {
	if c.reconciledRelease >= c.systemRelease {
		return fmt.Errorf("static infra reconcile blocked: reconciledRelease=%d equals systemRelease=%d", c.reconciledRelease, c.systemRelease)
	}
	c.reconciledRelease = c.systemRelease
	c.infraReconcileCount++
	return c.recorder.Record(Observation{
		Action: "ReconcileStaticInfra",
		State:  c.snapshot(),
	})
}

func (c *DAGController) CommitTenantWorkload() error {
	if c.stages[3] != StageHealthy {
		return fmt.Errorf("cannot commit tenant workload while stage 3 is %s", c.stages[3])
	}
	if c.tenantPendingPaths >= 3 {
		return fmt.Errorf("tenant pending paths limit reached: %d", c.tenantPendingPaths)
	}
	c.tenantPendingPaths++
	return c.recorder.Record(Observation{
		Action: "CommitTenantWorkload",
		State:  c.snapshot(),
	})
}

func (c *DAGController) TargetedTenantReconcile() error {
	if c.tenantPendingPaths <= 0 {
		return fmt.Errorf("no pending tenant paths to reconcile")
	}
	c.tenantPendingPaths--
	return c.recorder.Record(Observation{
		Action: "TargetedTenantReconcile",
		State:  c.snapshot(),
	})
}

func (c *DAGController) snapshot() map[string]any {
	// everystate conform expects stringified keys in JSON objects for integer-keyed TLA+ functions.
	stageMap := map[string]string{
		"0": c.stages[0],
		"1": c.stages[1],
		"2": c.stages[2],
		"3": c.stages[3],
	}
	return map[string]any{
		"stageState":          stageMap,
		"systemRelease":       c.systemRelease,
		"reconciledRelease":   c.reconciledRelease,
		"infraReconcileCount": c.infraReconcileCount,
		"tenantPendingPaths":  c.tenantPendingPaths,
	}
}

func RunConformanceSequence(tlaPath, cfgPath, tracePath string) (string, error) {
	rec, err := NewFileTraceRecorder(tracePath)
	if err != nil {
		return "", err
	}
	ctrl := NewDAGController(3, rec)
	if err := ctrl.RecordInitialState(); err != nil {
		_ = rec.Close()
		return "", err
	}
	if err := ctrl.PromoteStage(1); err == nil {
		_ = rec.Close()
		return "", fmt.Errorf("expected out-of-order PromoteStage(1) to fail")
	}
	if err := ctrl.CommitTenantWorkload(); err == nil {
		_ = rec.Close()
		return "", fmt.Errorf("expected CommitTenantWorkload before stage 3 healthy to fail")
	}
	if err := ctrl.BumpSystemRelease(); err == nil {
		_ = rec.Close()
		return "", fmt.Errorf("expected BumpSystemRelease before stage 3 healthy to fail")
	}
	for s := 0; s <= 3; s++ {
		if err := ctrl.PromoteStage(s); err != nil {
			_ = rec.Close()
			return "", err
		}
	}
	if err := ctrl.ReconcileStaticInfra(); err == nil {
		_ = rec.Close()
		return "", fmt.Errorf("expected ReconcileStaticInfra without release bump to fail")
	}
	if err := ctrl.CommitTenantWorkload(); err != nil {
		_ = rec.Close()
		return "", err
	}
	if err := ctrl.TargetedTenantReconcile(); err != nil {
		_ = rec.Close()
		return "", err
	}
	if err := ctrl.BumpSystemRelease(); err != nil {
		_ = rec.Close()
		return "", err
	}
	if err := ctrl.ReconcileStaticInfra(); err != nil {
		_ = rec.Close()
		return "", err
	}
	if err := rec.Close(); err != nil {
		return "", err
	}

	return runEverystateConform(cfgPath, tracePath, tlaPath)
}

func runEverystateConform(cfgPath, tracePath, tlaPath string) (string, error) {
	var cmd *exec.Cmd
	if bin, err := exec.LookPath("everystate"); err == nil {
		cmd = exec.Command(bin, "conform", "-config", cfgPath, "-trace", tracePath, tlaPath)
	} else {
		cmd = exec.Command("bunx", "everystate@0.4.6", "conform", "-config", cfgPath, "-trace", tracePath, tlaPath)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("everystate conform failed: %w\n%s", err, string(out))
	}
	return string(out), nil
}

type BringupController struct {
	stage0           string
	stage1           string
	stage2           string
	stage3           string
	storageReady     bool
	pvcState         string
	coreReady        bool
	gitCaTrusted     bool
	gitRepoState     string
	tenantsState     string
	staticInfraState string
	recorder         *TraceRecorder
}

func NewBringupController(recorder *TraceRecorder) *BringupController {
	return &BringupController{
		stage0:           StagePending,
		stage1:           StagePending,
		stage2:           StagePending,
		stage3:           StagePending,
		storageReady:     false,
		pvcState:         "Unbound",
		coreReady:        false,
		gitCaTrusted:     false,
		gitRepoState:     "NotReady",
		tenantsState:     StagePending,
		staticInfraState: StagePending,
		recorder:         recorder,
	}
}

func (b *BringupController) snapshot() map[string]any {
	return map[string]any{
		"stage0":           b.stage0,
		"stage1":           b.stage1,
		"stage2":           b.stage2,
		"stage3":           b.stage3,
		"storageReady":     b.storageReady,
		"pvcState":         b.pvcState,
		"coreReady":        b.coreReady,
		"gitCaTrusted":     b.gitCaTrusted,
		"gitRepoState":     b.gitRepoState,
		"tenantsState":     b.tenantsState,
		"staticInfraState": b.staticInfraState,
	}
}

func (b *BringupController) record(action string, obsOut *[]Observation) error {
	obs := Observation{
		Action: action,
		State:  b.snapshot(),
	}
	if obsOut != nil {
		*obsOut = append(*obsOut, obs)
	}
	return b.recorder.Record(obs)
}

func (b *BringupController) RecordInitialState(obsOut *[]Observation) error {
	return b.record("", obsOut)
}

func (b *BringupController) PromoteStage0(obsOut *[]Observation) error {
	if b.stage0 != StagePending {
		return fmt.Errorf("stage0 already %s", b.stage0)
	}
	b.stage0 = StageHealthy
	return b.record("PromoteStage0", obsOut)
}

func (b *BringupController) StorageProvisionerReady(obsOut *[]Observation) error {
	if b.stage0 != StageHealthy || b.storageReady {
		return fmt.Errorf("storage provisioner cannot transition (stage0=%s storageReady=%v)", b.stage0, b.storageReady)
	}
	b.storageReady = true
	return b.record("StorageProvisionerReady", obsOut)
}

func (b *BringupController) PromoteStage1(obsOut *[]Observation) error {
	if b.stage0 != StageHealthy || !b.storageReady || b.stage1 != StagePending {
		return fmt.Errorf("cannot promote stage1 (stage0=%s storageReady=%v stage1=%s)", b.stage0, b.storageReady, b.stage1)
	}
	b.stage1 = StageHealthy
	return b.record("PromoteStage1", obsOut)
}

func (b *BringupController) PromoteStage2(obsOut *[]Observation) error {
	if b.stage1 != StageHealthy || b.stage2 != StagePending {
		return fmt.Errorf("cannot promote stage2 (stage1=%s stage2=%s)", b.stage1, b.stage2)
	}
	b.stage2 = StageHealthy
	return b.record("PromoteStage2", obsOut)
}

func (b *BringupController) BindStatePVCAndStartCore(obsOut *[]Observation) error {
	if b.stage2 != StageHealthy || b.pvcState != "Unbound" || b.coreReady {
		return fmt.Errorf("cannot bind state PVC (stage2=%s pvcState=%s coreReady=%v)", b.stage2, b.pvcState, b.coreReady)
	}
	b.pvcState = "Bound"
	b.coreReady = true
	return b.record("BindStatePVCAndStartCore", obsOut)
}

func (b *BringupController) TrustInternalGitCA(obsOut *[]Observation) error {
	if !b.coreReady || b.gitCaTrusted {
		return fmt.Errorf("cannot trust internal git CA (coreReady=%v gitCaTrusted=%v)", b.coreReady, b.gitCaTrusted)
	}
	b.gitCaTrusted = true
	return b.record("TrustInternalGitCA", obsOut)
}

func (b *BringupController) PromoteStage3(obsOut *[]Observation) error {
	if b.stage2 != StageHealthy || !b.coreReady || b.stage3 != StagePending {
		return fmt.Errorf("cannot promote stage3 (stage2=%s coreReady=%v stage3=%s)", b.stage2, b.coreReady, b.stage3)
	}
	b.stage3 = StageHealthy
	return b.record("PromoteStage3", obsOut)
}

func (b *BringupController) ReconcileStateGitRepo(obsOut *[]Observation) error {
	if !b.coreReady || !b.gitCaTrusted || b.gitRepoState != "NotReady" {
		return fmt.Errorf("cannot reconcile state git repo (coreReady=%v gitCaTrusted=%v gitRepoState=%s)", b.coreReady, b.gitCaTrusted, b.gitRepoState)
	}
	b.gitRepoState = "Ready"
	return b.record("ReconcileStateGitRepo", obsOut)
}

func (b *BringupController) ReconcileTenants(obsOut *[]Observation) error {
	if b.stage3 != StageHealthy || b.gitRepoState != "Ready" || b.tenantsState != StagePending {
		return fmt.Errorf("cannot reconcile tenants (stage3=%s gitRepoState=%s tenantsState=%s)", b.stage3, b.gitRepoState, b.tenantsState)
	}
	b.tenantsState = "Ready"
	return b.record("ReconcileTenants", obsOut)
}

func (b *BringupController) ReconcileStaticInfra(obsOut *[]Observation) error {
	if b.stage3 != StageHealthy || b.gitRepoState != "Ready" || b.staticInfraState != StagePending {
		return fmt.Errorf("cannot reconcile static infra (stage3=%s gitRepoState=%s staticInfraState=%s)", b.stage3, b.gitRepoState, b.staticInfraState)
	}
	b.staticInfraState = "Ready"
	return b.record("ReconcileStaticInfra", obsOut)
}

func RunBringupConformanceFromManifests(repoRoot, tlaPath, cfgPath, tracePath string) (string, error) {
	if err := ValidateBootstrapDAG(repoRoot); err != nil {
		return "", err
	}
	stage1Docs, err := ParseYAMLDocuments(filepath.Join(repoRoot, "bootstrap", "stage-1-csi-git", "ks.yaml"))
	if err != nil || len(stage1Docs) == 0 {
		return "", fmt.Errorf("read stage-1-csi-git ks.yaml: %v", err)
	}
	if w, ok := nestedBool(stage1Docs[0], "spec", "wait"); !ok || w {
		return "", fmt.Errorf("stage-1-csi-git must keep wait=false")
	}
	stage3Docs, err := ParseYAMLDocuments(filepath.Join(repoRoot, "bootstrap", "stage-3-ark-core", "ks.yaml"))
	if err != nil || len(stage3Docs) == 0 {
		return "", fmt.Errorf("read stage-3-ark-core ks.yaml: %v", err)
	}
	if w, ok := nestedBool(stage3Docs[0], "spec", "wait"); !ok || w {
		return "", fmt.Errorf("stage-3-ark-core must keep wait=false")
	}
	rxDocs, err := ParseYAMLDocuments(filepath.Join(repoRoot, "bootstrap", "stage-3-ark-core", "receiver.yaml"))
	if err != nil {
		return "", err
	}
	var hasStateRepoCA, hasTenantsNoWait, hasStaticInfra bool
	for _, doc := range rxDocs {
		kind, _ := doc["kind"].(string)
		name := nestedString(doc, "metadata", "name")
		if kind == "GitRepository" && name == "ark-state-git" && nestedString(doc, "spec", "secretRef", "name") != "" {
			hasStateRepoCA = true
		}
		if kind == "Kustomization" && name == "ark-tenants" {
			if w, ok := nestedBool(doc, "spec", "wait"); ok && !w {
				hasTenantsNoWait = true
			}
		}
		if kind == "Kustomization" && name == "ark-static-infra" {
			hasStaticInfra = true
		}
	}
	if !hasStateRepoCA || !hasTenantsNoWait || !hasStaticInfra {
		return "", fmt.Errorf("missing expected stage-3 child Flux resources (ca=%v tenantsNoWait=%v staticInfra=%v)", hasStateRepoCA, hasTenantsNoWait, hasStaticInfra)
	}

	rec, err := NewFileTraceRecorder(tracePath)
	if err != nil {
		return "", err
	}
	ctrl := NewBringupController(rec)
	if err := ctrl.RecordInitialState(nil); err != nil {
		_ = rec.Close()
		return "", err
	}
	if err := ctrl.PromoteStage1(nil); err == nil {
		_ = rec.Close()
		return "", fmt.Errorf("expected PromoteStage1 before storageReady to fail")
	}
	if err := ctrl.PromoteStage3(nil); err == nil {
		_ = rec.Close()
		return "", fmt.Errorf("expected PromoteStage3 before coreReady to fail")
	}
	if err := ctrl.ReconcileStateGitRepo(nil); err == nil {
		_ = rec.Close()
		return "", fmt.Errorf("expected ReconcileStateGitRepo before gitCaTrusted to fail")
	}
	if err := ctrl.ReconcileTenants(nil); err == nil {
		_ = rec.Close()
		return "", fmt.Errorf("expected ReconcileTenants before stage3 healthy to fail")
	}

	steps := []func(*[]Observation) error{
		ctrl.PromoteStage0,
		ctrl.StorageProvisionerReady,
		ctrl.PromoteStage1,
		ctrl.PromoteStage2,
		ctrl.BindStatePVCAndStartCore,
		ctrl.TrustInternalGitCA,
		ctrl.PromoteStage3,
		ctrl.ReconcileStateGitRepo,
		ctrl.ReconcileTenants,
		ctrl.ReconcileStaticInfra,
	}
	for _, fn := range steps {
		if err := fn(nil); err != nil {
			_ = rec.Close()
			return "", err
		}
	}
	if err := rec.Close(); err != nil {
		return "", err
	}
	return runEverystateConform(cfgPath, tracePath, tlaPath)
}

type FluxBringupSnapshot struct {
	ReadyKustomizations []string `json:"kustomizations"`
	ReadyGitRepos       []string `json:"gitRepositories"`
	StorageReady        bool     `json:"storageReady"`
	PVCBound            bool     `json:"pvcBound"`
	CoreReady           bool     `json:"coreReady"`
	GitCATrusted        bool     `json:"gitCaTrusted"`
}

func BuildBringupTraceFromFluxJSON(rawJSON []byte) ([]Observation, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty Flux JSON snapshot payload")
	}
	var snapshots []FluxBringupSnapshot
	if err := json.Unmarshal(trimmed, &snapshots); err != nil {
		return nil, fmt.Errorf("decode Flux JSON snapshots: %w", err)
	}
	if len(snapshots) == 0 {
		return nil, fmt.Errorf("at least one Flux JSON snapshot is required")
	}

	ctrl := NewBringupController(nil)
	var obs []Observation
	if err := ctrl.RecordInitialState(&obs); err != nil {
		return nil, err
	}

	toSet := func(items []string) map[string]bool {
		m := make(map[string]bool, len(items))
		for _, item := range items {
			m[strings.TrimSpace(item)] = true
		}
		return m
	}

	for idx, snap := range snapshots {
		ks := toSet(snap.ReadyKustomizations)
		gr := toSet(snap.ReadyGitRepos)

		if ks["ark-stage-0-cni"] && ctrl.stage0 == StagePending {
			if err := ctrl.PromoteStage0(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if snap.StorageReady && !ctrl.storageReady {
			if err := ctrl.StorageProvisionerReady(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if ks["ark-stage-1-csi-git"] && ctrl.stage1 == StagePending {
			if err := ctrl.PromoteStage1(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if ks["ark-stage-2-kubevirt"] && ctrl.stage2 == StagePending {
			if err := ctrl.PromoteStage2(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if (snap.PVCBound || snap.CoreReady) && ctrl.pvcState == "Unbound" {
			if !snap.PVCBound || !snap.CoreReady {
				return nil, fmt.Errorf("snapshot[%d]: pvcBound (%v) and coreReady (%v) out of lockstep", idx, snap.PVCBound, snap.CoreReady)
			}
			if err := ctrl.BindStatePVCAndStartCore(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if snap.GitCATrusted && !ctrl.gitCaTrusted {
			if err := ctrl.TrustInternalGitCA(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if ks["ark-stage-3-ark-core"] && ctrl.stage3 == StagePending {
			if err := ctrl.PromoteStage3(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if gr["ark-state-git"] && ctrl.gitRepoState == "NotReady" {
			if err := ctrl.ReconcileStateGitRepo(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if ks["ark-tenants"] && ctrl.tenantsState == StagePending {
			if err := ctrl.ReconcileTenants(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if ks["ark-static-infra"] && ctrl.staticInfraState == StagePending {
			if err := ctrl.ReconcileStaticInfra(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
	}

	return obs, nil
}
