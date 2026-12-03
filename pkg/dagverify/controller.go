package dagverify

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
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

	cmd := exec.Command("everystate", "conform", "-config", cfgPath, "-trace", tracePath, tlaPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("everystate conform failed: %w\n%s", err, string(out))
	}
	return string(out), nil
}
