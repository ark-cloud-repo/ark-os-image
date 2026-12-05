package dagverify

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

func (b *BringupController) BindStatePVC(obsOut *[]Observation) error {
	if b.stage2 != StageHealthy || b.pvcState != "Unbound" {
		return fmt.Errorf("cannot bind state PVC (stage2=%s pvcState=%s)", b.stage2, b.pvcState)
	}
	b.pvcState = "Bound"
	return b.record("BindStatePVC", obsOut)
}

func (b *BringupController) StartControlPlaneCore(obsOut *[]Observation) error {
	if b.pvcState != "Bound" || b.coreReady {
		return fmt.Errorf("cannot start control-plane core (pvcState=%s coreReady=%v)", b.pvcState, b.coreReady)
	}
	b.coreReady = true
	return b.record("StartControlPlaneCore", obsOut)
}

func (b *BringupController) TrustInternalGitCA(obsOut *[]Observation) error {
	if b.gitCaTrusted {
		return fmt.Errorf("internal git CA already trusted")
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

func RunBringupConformanceFromFluxFile(repoRoot, observationsPath, tlaPath, cfgPath, tracePath string) (string, error) {
	if err := ValidateBootstrapDAG(repoRoot); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(observationsPath)
	if err != nil {
		return "", fmt.Errorf("read Flux observations %s: %w", observationsPath, err)
	}
	obs, err := BuildBringupTraceFromFluxJSON(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %w", filepath.Base(observationsPath), err)
	}
	rec, err := NewFileTraceRecorder(tracePath)
	if err != nil {
		return "", err
	}
	for _, item := range obs {
		if err := rec.Record(item); err != nil {
			_ = rec.Close()
			return "", err
		}
	}
	if err := rec.Close(); err != nil {
		return "", err
	}
	return runEverystateConform(cfgPath, tracePath, tlaPath)
}

func RunBringupConformanceFromManifests(repoRoot, tlaPath, cfgPath, tracePath string) (string, error) {
	freshPath := filepath.Join(repoRoot, "specs", "tla", "traces", "bringup_fresh_flux_observations.json")
	outFresh, err := RunBringupConformanceFromFluxFile(repoRoot, freshPath, tlaPath, cfgPath, tracePath)
	if err != nil {
		return "", err
	}
	upgradePath := filepath.Join(repoRoot, "specs", "tla", "traces", "bringup_v021_upgrade_observations.json")
	upgradeTracePath := strings.TrimSuffix(tracePath, ".ndjson") + "_v021_upgrade.ndjson"
	outUpgrade, err := RunBringupConformanceFromFluxFile(repoRoot, upgradePath, tlaPath, cfgPath, upgradeTracePath)
	if err != nil {
		return "", err
	}
	return outFresh + "\n" + outUpgrade, nil
}

type K8sObjectMeta struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	Generation int64  `json:"generation,omitempty"`
}

type K8sCondition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason,omitempty"`
	Message            string `json:"message,omitempty"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
}

type FluxArtifact struct {
	Revision string `json:"revision"`
	Digest   string `json:"digest,omitempty"`
}

type FluxKustomizationObs struct {
	Metadata K8sObjectMeta `json:"metadata"`
	Status   struct {
		ObservedGeneration  int64          `json:"observedGeneration,omitempty"`
		LastAppliedRevision string         `json:"lastAppliedRevision,omitempty"`
		Conditions          []K8sCondition `json:"conditions,omitempty"`
	} `json:"status"`
}

type FluxGitRepositoryObs struct {
	Metadata K8sObjectMeta `json:"metadata"`
	Spec     struct {
		URL       string `json:"url,omitempty"`
		SecretRef *struct {
			Name string `json:"name,omitempty"`
		} `json:"secretRef,omitempty"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64          `json:"observedGeneration,omitempty"`
		Conditions         []K8sCondition `json:"conditions,omitempty"`
		Artifact           *FluxArtifact  `json:"artifact,omitempty"`
	} `json:"status"`
}

type K8sDeploymentObs struct {
	Metadata K8sObjectMeta `json:"metadata"`
	Spec     struct {
		Replicas *int32 `json:"replicas,omitempty"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration,omitempty"`
		Replicas           int32 `json:"replicas,omitempty"`
		ReadyReplicas      int32 `json:"readyReplicas,omitempty"`
	} `json:"status"`
}

type K8sPVCObs struct {
	Metadata K8sObjectMeta `json:"metadata"`
	Status   struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

type K8sSecretObs struct {
	Metadata K8sObjectMeta     `json:"metadata"`
	Data     map[string]string `json:"data,omitempty"`
}

type TLSProbeObs struct {
	Endpoint         string `json:"endpoint,omitempty"`
	ProbeTarget      string `json:"probeTarget,omitempty"`
	ServerName       string `json:"serverName,omitempty"`
	PresentedLeafCrt string `json:"presentedLeafCrt"`
}

type ClusterBringupSnapshot struct {
	CapturedAt          string                 `json:"capturedAt,omitempty"`
	ExpectedGitRevision string                 `json:"expectedGitRevision,omitempty"`
	Kustomizations      []FluxKustomizationObs `json:"kustomizations"`
	GitRepositories     []FluxGitRepositoryObs `json:"gitRepositories"`
	Deployments         []K8sDeploymentObs     `json:"deployments"`
	PVCs                []K8sPVCObs            `json:"pvcs"`
	Secrets             []K8sSecretObs         `json:"secrets"`
	TLSProbe            *TLSProbeObs           `json:"tlsProbe,omitempty"`
}

func validatePublicOnlySecrets(secrets []K8sSecretObs) error {
	for _, s := range secrets {
		ns := strings.TrimSpace(s.Metadata.Namespace)
		name := strings.TrimSpace(s.Metadata.Name)
		var allowedKey string
		switch {
		case ns == "flux-system" && name == "ark-git-internal-token":
			allowedKey = "ca.crt"
		case ns == "ark-system" && name == "ark-control-plane-tls":
			allowedKey = "tls.crt"
		default:
			return fmt.Errorf("unexpected secret %s/%s in public bringup snapshot", ns, name)
		}
		for k := range s.Data {
			if k != allowedKey {
				return fmt.Errorf("secret %s/%s contains forbidden key %q (only %q allowed in bringup snapshot)", ns, name, k, allowedKey)
			}
		}
	}
	return nil
}

func hasReadyConditionForGeneration(gen, obsGen int64, conds []K8sCondition) bool {
	if gen <= 0 || obsGen != gen {
		return false
	}
	for _, c := range conds {
		if strings.EqualFold(strings.TrimSpace(c.Type), "Ready") && strings.EqualFold(strings.TrimSpace(c.Status), "True") {
			if c.ObservedGeneration > 0 && c.ObservedGeneration != gen {
				return false
			}
			return true
		}
	}
	return false
}

func isKustomizationReady(items []FluxKustomizationObs, namespace, name string) bool {
	for _, item := range items {
		ns := strings.TrimSpace(item.Metadata.Namespace)
		if ns == "" {
			ns = "flux-system"
		}
		if item.Metadata.Name == name && ns == namespace && hasReadyConditionForGeneration(item.Metadata.Generation, item.Status.ObservedGeneration, item.Status.Conditions) {
			return true
		}
	}
	return false
}

func isKustomizationReadyAtRevision(items []FluxKustomizationObs, namespace, name, expectedRev string) bool {
	wantRev := strings.TrimSpace(expectedRev)
	if wantRev == "" {
		return false
	}
	for _, item := range items {
		ns := strings.TrimSpace(item.Metadata.Namespace)
		if ns == "" {
			ns = "flux-system"
		}
		if item.Metadata.Name == name && ns == namespace &&
			hasReadyConditionForGeneration(item.Metadata.Generation, item.Status.ObservedGeneration, item.Status.Conditions) &&
			strings.TrimSpace(item.Status.LastAppliedRevision) == wantRev {
			return true
		}
	}
	return false
}

func fluxGitRepoStatus(items []FluxGitRepositoryObs, namespace, name, expectedRev string) (ready bool, hasArtifact bool, matchesExpectedRev bool) {
	wantRev := strings.TrimSpace(expectedRev)
	for _, item := range items {
		ns := strings.TrimSpace(item.Metadata.Namespace)
		if ns == "" {
			ns = "flux-system"
		}
		if item.Metadata.Name == name && ns == namespace {
			ready = hasReadyConditionForGeneration(item.Metadata.Generation, item.Status.ObservedGeneration, item.Status.Conditions)
			if item.Status.Artifact != nil && strings.TrimSpace(item.Status.Artifact.Revision) != "" && strings.TrimSpace(item.Status.Artifact.Digest) != "" {
				hasArtifact = true
				matchesExpectedRev = wantRev != "" && strings.TrimSpace(item.Status.Artifact.Revision) == wantRev
			}
			return ready, hasArtifact, matchesExpectedRev
		}
	}
	return false, false, false
}

func isDeploymentReady(items []K8sDeploymentObs, namespace, name string) bool {
	for _, item := range items {
		if item.Metadata.Namespace == namespace && item.Metadata.Name == name {
			if item.Metadata.Generation <= 0 || item.Status.ObservedGeneration != item.Metadata.Generation {
				return false
			}
			want := int32(1)
			if item.Spec.Replicas != nil && *item.Spec.Replicas > 0 {
				want = *item.Spec.Replicas
			}
			return item.Status.ReadyReplicas >= want
		}
	}
	return false
}

func isPVCBound(items []K8sPVCObs, namespace, name string) bool {
	for _, item := range items {
		if item.Metadata.Namespace == namespace && item.Metadata.Name == name {
			return strings.EqualFold(strings.TrimSpace(item.Status.Phase), "Bound")
		}
	}
	return false
}

func decodeSecretCerts(rawB64 string) ([]*x509.Certificate, bool) {
	trimmed := strings.TrimSpace(rawB64)
	if trimmed == "" {
		return nil, false
	}
	rawPEM, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, false
	}
	var certs []*x509.Certificate
	rest := rawPEM
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, parseErr := x509.ParseCertificate(blk.Bytes)
		if parseErr != nil {
			return nil, false
		}
		certs = append(certs, cert)
	}
	return certs, len(certs) > 0
}

func verifyLeafAgainstRoots(rawB64 string, roots *x509.CertPool) error {
	leafCerts, ok := decodeSecretCerts(rawB64)
	if !ok {
		return fmt.Errorf("missing or invalid leaf certificate")
	}
	if _, err := leafCerts[0].Verify(x509.VerifyOptions{
		DNSName: "ark-control-plane.ark-system.svc.cluster.local",
		Roots:   roots,
	}); err != nil {
		return fmt.Errorf("leaf certificate verification failed: %w", err)
	}
	return nil
}

func verifyBringupTLS(secrets []K8sSecretObs, tlsProbe *TLSProbeObs, requirePresentedLeaf bool) (caTrusted bool, err error) {
	var gitSecret, tlsSecret *K8sSecretObs
	for i := range secrets {
		s := &secrets[i]
		if s.Metadata.Namespace == "flux-system" && s.Metadata.Name == "ark-git-internal-token" {
			gitSecret = s
		}
		if s.Metadata.Namespace == "ark-system" && s.Metadata.Name == "ark-control-plane-tls" {
			tlsSecret = s
		}
	}
	if gitSecret == nil {
		if requirePresentedLeaf {
			return false, fmt.Errorf("flux-system/ark-git-internal-token missing when verifying TLS")
		}
		return false, nil
	}
	caCerts, ok := decodeSecretCerts(gitSecret.Data["ca.crt"])
	if !ok {
		if requirePresentedLeaf {
			return false, fmt.Errorf("flux-system/ark-git-internal-token missing valid ca.crt")
		}
		return false, nil
	}
	hasCA := false
	roots := x509.NewCertPool()
	for _, c := range caCerts {
		if c.IsCA {
			hasCA = true
		}
		roots.AddCert(c)
	}
	if !hasCA {
		return false, fmt.Errorf("ca.crt does not contain a CA certificate")
	}
	if tlsSecret != nil && strings.TrimSpace(tlsSecret.Data["tls.crt"]) != "" {
		if err := verifyLeafAgainstRoots(tlsSecret.Data["tls.crt"], roots); err != nil {
			return false, fmt.Errorf("secret ark-control-plane-tls: %w", err)
		}
	}
	if requirePresentedLeaf {
		const expectedSvcEndpoint = "ark-control-plane.ark-system.svc.cluster.local:8443"
		const expectedSNI = "ark-control-plane.ark-system.svc.cluster.local"
		if tlsProbe == nil || strings.TrimSpace(tlsProbe.PresentedLeafCrt) == "" {
			return false, fmt.Errorf("missing live tlsProbe.presentedLeafCrt")
		}
		if strings.TrimSpace(tlsProbe.Endpoint) != expectedSvcEndpoint {
			return false, fmt.Errorf("tlsProbe.endpoint %q must equal %q (control-plane internal Git TLS service, not NodePort 30443)", tlsProbe.Endpoint, expectedSvcEndpoint)
		}
		if strings.HasSuffix(strings.TrimSpace(tlsProbe.ProbeTarget), ":30443") {
			return false, fmt.Errorf("tlsProbe.probeTarget %q targets web console NodePort 30443 instead of control-plane 8443", tlsProbe.ProbeTarget)
		}
		if strings.TrimSpace(tlsProbe.ServerName) != expectedSNI {
			return false, fmt.Errorf("unexpected tlsProbe serverName %q (want %s)", tlsProbe.ServerName, expectedSNI)
		}
		if err := verifyLeafAgainstRoots(tlsProbe.PresentedLeafCrt, roots); err != nil {
			return false, fmt.Errorf("tlsProbe presented leaf: %w", err)
		}
	}
	return true, nil
}

func BuildBringupTraceFromFluxJSON(rawJSON []byte) ([]Observation, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty Flux JSON snapshot payload")
	}
	var snapshots []ClusterBringupSnapshot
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

	for idx, snap := range snapshots {
		if err := validatePublicOnlySecrets(snap.Secrets); err != nil {
			return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
		}
		if strings.TrimSpace(snap.ExpectedGitRevision) == "" {
			return nil, fmt.Errorf("snapshot[%d]: missing mandatory expectedGitRevision", idx)
		}
		if isKustomizationReady(snap.Kustomizations, "flux-system", "ark-stage-0-cni") && ctrl.stage0 == StagePending {
			if err := ctrl.PromoteStage0(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if isDeploymentReady(snap.Deployments, "local-path-storage", "local-path-provisioner") && !ctrl.storageReady {
			if err := ctrl.StorageProvisionerReady(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if isKustomizationReady(snap.Kustomizations, "flux-system", "ark-stage-1-csi-git") && ctrl.stage1 == StagePending {
			if err := ctrl.PromoteStage1(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if isKustomizationReady(snap.Kustomizations, "flux-system", "ark-stage-2-kubevirt") && ctrl.stage2 == StagePending {
			if err := ctrl.PromoteStage2(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if isPVCBound(snap.PVCs, "ark-system", "ark-state-git") && ctrl.pvcState == "Unbound" {
			if err := ctrl.BindStatePVC(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}

		depCoreReady := isDeploymentReady(snap.Deployments, "ark-system", "ark-control-plane")
		gitRepoReady, hasArtifact, matchesExpectedRev := fluxGitRepoStatus(snap.GitRepositories, "flux-system", "ark-state-git", snap.ExpectedGitRevision)
		caTrusted, tlsErr := verifyBringupTLS(snap.Secrets, snap.TLSProbe, depCoreReady || gitRepoReady)
		if tlsErr != nil {
			return nil, fmt.Errorf("snapshot[%d]: %w", idx, tlsErr)
		}
		if caTrusted && !ctrl.gitCaTrusted {
			if err := ctrl.TrustInternalGitCA(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if depCoreReady && !ctrl.coreReady {
			if err := ctrl.StartControlPlaneCore(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if isKustomizationReady(snap.Kustomizations, "flux-system", "ark-stage-3-ark-core") && ctrl.stage3 == StagePending {
			if err := ctrl.PromoteStage3(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if gitRepoReady {
			if !caTrusted {
				return nil, fmt.Errorf("snapshot[%d]: GitRepository/ark-state-git Ready without valid CA certificate in flux-system/ark-git-internal-token", idx)
			}
			if !hasArtifact {
				return nil, fmt.Errorf("snapshot[%d]: GitRepository/ark-state-git Ready without status.artifact revision/digest", idx)
			}
			if !matchesExpectedRev {
				return nil, fmt.Errorf("snapshot[%d]: GitRepository/ark-state-git artifact revision does not match expectedGitRevision %q", idx, snap.ExpectedGitRevision)
			}
			if ctrl.gitRepoState == "NotReady" {
				if err := ctrl.ReconcileStateGitRepo(&obs); err != nil {
					return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
				}
			}
		}
		if isKustomizationReadyAtRevision(snap.Kustomizations, "flux-system", "ark-tenants", snap.ExpectedGitRevision) && ctrl.tenantsState == StagePending {
			if err := ctrl.ReconcileTenants(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
		if isKustomizationReadyAtRevision(snap.Kustomizations, "flux-system", "ark-static-infra", snap.ExpectedGitRevision) && ctrl.staticInfraState == StagePending {
			if err := ctrl.ReconcileStaticInfra(&obs); err != nil {
				return nil, fmt.Errorf("snapshot[%d]: %w", idx, err)
			}
		}
	}

	if ctrl.stage0 != StageHealthy ||
		ctrl.stage1 != StageHealthy ||
		ctrl.stage2 != StageHealthy ||
		ctrl.stage3 != StageHealthy ||
		ctrl.pvcState != "Bound" ||
		!ctrl.coreReady ||
		!ctrl.gitCaTrusted ||
		ctrl.gitRepoState != "Ready" ||
		ctrl.tenantsState != "Ready" ||
		ctrl.staticInfraState != "Ready" {
		return nil, fmt.Errorf("incomplete bringup trace: final state=%v", ctrl.snapshot())
	}

	lastSnap := snapshots[len(snapshots)-1]
	if err := verifyFinalConvergedSnapshot(lastSnap); err != nil {
		return nil, fmt.Errorf("final snapshot not converged: %w", err)
	}

	return obs, nil
}

func verifyFinalConvergedSnapshot(snap ClusterBringupSnapshot) error {
	expRev := strings.TrimSpace(snap.ExpectedGitRevision)
	if expRev == "" {
		return fmt.Errorf("missing expectedGitRevision")
	}
	for _, ks := range []string{"ark-stage-0-cni", "ark-stage-1-csi-git", "ark-stage-2-kubevirt", "ark-stage-3-ark-core"} {
		if !isKustomizationReady(snap.Kustomizations, "flux-system", ks) {
			return fmt.Errorf("Kustomization flux-system/%s is not Ready at current generation", ks)
		}
	}
	if !isDeploymentReady(snap.Deployments, "local-path-storage", "local-path-provisioner") {
		return fmt.Errorf("Deployment local-path-storage/local-path-provisioner is not Ready at current generation")
	}
	if !isDeploymentReady(snap.Deployments, "ark-system", "ark-control-plane") {
		return fmt.Errorf("Deployment ark-system/ark-control-plane is not Ready at current generation")
	}
	if !isPVCBound(snap.PVCs, "ark-system", "ark-state-git") {
		return fmt.Errorf("PVC ark-system/ark-state-git is not Bound")
	}
	if ok, err := verifyBringupTLS(snap.Secrets, snap.TLSProbe, true); err != nil || !ok {
		if err != nil {
			return err
		}
		return fmt.Errorf("control-plane internal Git TLS verification failed")
	}
	gitReady, hasArtifact, matchesRev := fluxGitRepoStatus(snap.GitRepositories, "flux-system", "ark-state-git", expRev)
	if !gitReady || !hasArtifact || !matchesRev {
		return fmt.Errorf("GitRepository flux-system/ark-state-git is not Ready at expectedGitRevision %q", expRev)
	}
	if !isKustomizationReadyAtRevision(snap.Kustomizations, "flux-system", "ark-tenants", expRev) {
		return fmt.Errorf("Kustomization flux-system/ark-tenants is not Ready at lastAppliedRevision %q", expRev)
	}
	if !isKustomizationReadyAtRevision(snap.Kustomizations, "flux-system", "ark-static-infra", expRev) {
		return fmt.Errorf("Kustomization flux-system/ark-static-infra is not Ready at lastAppliedRevision %q", expRev)
	}
	return nil
}
