package dagverify

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const MaxTalosInlineManifestBytes = 100 * 1024

func FindRepoRoot(startDir string) (string, error) {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return "", err
	}
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, "bootstrap")); err == nil {
				return dir, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("could not locate ark-os-image root from %s", startDir)
}

func FindPlanningTLAPaths(repoRoot string) (string, string, error) {
	dir, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", "", err
	}
	for i := 0; i < 4; i++ {
		tla := filepath.Join(dir, "ark-planning", "specs", "tla", "BootstrapDAG.tla")
		cfg := filepath.Join(dir, "ark-planning", "specs", "tla", "BootstrapDAG.cfg")
		if _, err := os.Stat(tla); err == nil {
			if _, err := os.Stat(cfg); err == nil {
				return tla, cfg, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", "", fmt.Errorf("could not locate ark-planning/specs/tla/BootstrapDAG.tla from %s", repoRoot)
}

func ParseYAMLDocuments(path string) ([]map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("%s: contains no YAML documents", path)
	}
	return docs, nil
}

func ValidateAllYAML(repoRoot string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "_out" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("no YAML files found in %s", repoRoot)
	}
	for _, f := range files {
		if _, err := ParseYAMLDocuments(f); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func ValidateTalosConfigs(repoRoot string) error {
	if err := validateImagerProfiles(repoRoot); err != nil {
		return err
	}
	requiredMounts := []string{
		"/etc/openvswitch",
		"/var/run/openvswitch",
		"/var/log/openvswitch",
		"/opt/ovs-config",
		"/etc/cni/net.d",
	}
	expectedLabels := map[string][]string{
		"talos/controlplane.yaml": {"node-role.cloudos.io/controller", "node-role.cloudos.io/network-gw"},
		"talos/worker.yaml":       {"node-role.cloudos.io/compute", "node-role.cloudos.io/storage"},
		"talos/all-in-one.yaml": {
			"node-role.cloudos.io/controller",
			"node-role.cloudos.io/compute",
			"node-role.cloudos.io/storage",
			"node-role.cloudos.io/network-gw",
		},
	}

	for rel, labels := range expectedLabels {
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		docs, err := ParseYAMLDocuments(full)
		if err != nil {
			return err
		}
		doc := docs[0]

		cniName := nestedString(doc, "cluster", "network", "cni", "name")
		if cniName != "none" {
			return fmt.Errorf("%s: expected cluster.network.cni.name == none, got %q", rel, cniName)
		}

		if hardDisk := nestedString(doc, "machine", "install", "disk"); hardDisk != "" {
			return fmt.Errorf("%s: machine.install.disk must not be hardcoded (%q); use machine.install.diskSelector", rel, hardDisk)
		}
		if selectorSize := nestedString(doc, "machine", "install", "diskSelector", "size"); selectorSize == "" {
			return fmt.Errorf("%s: missing machine.install.diskSelector.size", rel)
		}
		if ep := nestedString(doc, "cluster", "controlPlane", "endpoint"); ep != "" {
			return fmt.Errorf("%s: cluster.controlPlane.endpoint must not be hardcoded (%q) in universal templates", rel, ep)
		}

		wipeVal, hasWipe := nestedBool(doc, "machine", "install", "wipe")
		if !hasWipe || wipeVal {
			return fmt.Errorf("%s: expected machine.install.wipe == false for A/B preservation", rel)
		}

		mounts := nestedSlice(doc, "machine", "kubelet", "extraMounts")
		mountSet := make(map[string]string)
		for _, item := range mounts {
			if m, ok := item.(map[string]any); ok {
				if dst, ok := m["destination"].(string); ok {
					src, _ := m["source"].(string)
					mountSet[dst] = src
				}
			}
		}
		for _, req := range requiredMounts {
			if _, ok := mountSet[req]; !ok {
				return fmt.Errorf("%s: missing kubelet extraMount %s", rel, req)
			}
		}
		if mountSet["/opt/ovs-config"] != "/var/lib/ovs-config" {
			return fmt.Errorf("%s: /opt/ovs-config mount source = %q, want /var/lib/ovs-config", rel, mountSet["/opt/ovs-config"])
		}
		validSubnets := stringSetFromSlice(nestedSlice(doc, "machine", "kubelet", "nodeIP", "validSubnets"))
		if !validSubnets["!100.64.0.0/16"] || !validSubnets["!10.244.0.0/16"] {
			return fmt.Errorf("%s: machine.kubelet.nodeIP.validSubnets must exclude CGNAT/pod CIDRs", rel)
		}

		nodeLabels := nestedMap(doc, "machine", "nodeLabels")
		for _, lbl := range labels {
			if _, ok := nodeLabels[lbl]; !ok {
				return fmt.Errorf("%s: missing nodeLabel %s", rel, lbl)
			}
		}

		inline := nestedSlice(doc, "cluster", "inlineManifests")
		totalBytes := 0
		var combined strings.Builder
		for _, item := range inline {
			if m, ok := item.(map[string]any); ok {
				if contents, ok := m["contents"].(string); ok {
					totalBytes += len(contents)
					combined.WriteString(contents)
					combined.WriteByte('\n')
				}
			}
		}
		if totalBytes >= MaxTalosInlineManifestBytes {
			return fmt.Errorf("%s: inlineManifests payload %d bytes exceeds %d budget", rel, totalBytes, MaxTalosInlineManifestBytes)
		}
		if rel != "talos/worker.yaml" {
			if totalBytes == 0 {
				return fmt.Errorf("%s: inlineManifests must include bootstrap manifests", rel)
			}
			body := combined.String()
			for _, token := range []string{"ark-system", "flux-system", "ark-bootstrap", "https://github.com/ark-cloud-repo/ark-os-image.git"} {
				if !strings.Contains(body, token) {
					return fmt.Errorf("%s: inlineManifests missing %q", rel, token)
				}
			}
			extras := stringSetFromSlice(nestedSlice(doc, "cluster", "extraManifests"))
			if len(extras) < 2 {
				return fmt.Errorf("%s: cluster.extraManifests must include Flux install and Ark RBAC URLs", rel)
			}
		}
	}
	return nil
}

func validateImagerProfiles(repoRoot string) error {
	profilePath := filepath.Join(repoRoot, "imager", "talos-profile.yaml")
	docs, err := ParseYAMLDocuments(profilePath)
	if err != nil {
		return err
	}
	if len(docs) != 3 {
		return fmt.Errorf("imager/talos-profile.yaml: expected 3 profile documents (iso, raw, qcow2), got %d", len(docs))
	}

	reqArgs := []string{"intel_iommu=on", "amd_iommu=on", "iommu=pt", "hugepagesz=1G", "module_blacklist=nouveau"}
	reqExts := []string{
		"siderolabs/iscsi-tools",
		"siderolabs/qemu-guest-agent",
		"siderolabs/util-linux-tools",
		"siderolabs/intel-ucode",
		"siderolabs/amd-ucode",
	}
	reqMods := []string{"openvswitch", "vfio-pci", "vhost_net", "kvm", "nbd"}

	seenTargets := make(map[string]bool)
	for i, doc := range docs {
		if ver, _ := doc["version"].(string); ver != "v1.9.5" {
			return fmt.Errorf("imager/talos-profile.yaml[%d]: version = %q, want v1.9.5", i, ver)
		}
		args := stringSetFromSlice(nestedSlice(doc, "customization", "extraKernelArgs"))
		for _, a := range reqArgs {
			if !args[a] {
				return fmt.Errorf("imager/talos-profile.yaml[%d]: missing kernel arg %s", i, a)
			}
		}
		exts := stringSetFromSlice(nestedSlice(doc, "customization", "systemExtensions", "officialExtensions"))
		for _, e := range reqExts {
			if !exts[e] {
				return fmt.Errorf("imager/talos-profile.yaml[%d]: missing extension %s", i, e)
			}
		}
		mods := make(map[string]bool)
		for _, item := range nestedSlice(doc, "input", "kernel", "modules") {
			if m, ok := item.(map[string]any); ok {
				if name, ok := m["name"].(string); ok {
					mods[name] = true
				}
			}
		}
		for _, mod := range reqMods {
			if !mods[mod] {
				return fmt.Errorf("imager/talos-profile.yaml[%d]: missing kernel module %s", i, mod)
			}
		}
		outKind := nestedString(doc, "output", "kind")
		if outKind == "iso" {
			seenTargets["iso"] = true
		} else if outKind == "image" {
			diskFmt := nestedString(doc, "output", "imageOptions", "diskFormat")
			seenTargets[diskFmt] = true
		}
	}
	for _, target := range []string{"iso", "raw", "qcow2"} {
		if !seenTargets[target] {
			return fmt.Errorf("imager/talos-profile.yaml: missing output target %s", target)
		}
	}
	return nil
}

func stringSetFromSlice(items []any) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out[s] = true
		}
	}
	return out
}

func normalizeBootstrapRelPath(raw string) string {
	cleaned := filepath.ToSlash(filepath.Clean(strings.TrimSpace(raw)))
	if cleaned == "." {
		return "."
	}
	if !strings.HasPrefix(cleaned, "./") && !strings.HasPrefix(cleaned, "/") {
		cleaned = "./" + cleaned
	}
	return cleaned
}

func pathContainsDirOrSubdir(base, candidate string) bool {
	return candidate == base || strings.HasPrefix(candidate, base+"/")
}

func ValidateBootstrapDAG(repoRoot string) error {
	bootstrapDir := filepath.Join(repoRoot, "bootstrap")
	kustomizations := make(map[string]map[string]any)
	kustomizationsByKey := make(map[string]map[string]any)
	receivers := make(map[string]map[string]any)
	gitRepos := make(map[string]map[string]any)
	fluxRoles := make(map[string]map[string]any)
	fluxRoleBindings := make(map[string]map[string]any)
	hasPVC := make(map[string]bool)
	hasSuspendedHelmRelease := make(map[string]bool)
	childKustomizations := make(map[string][]string)
	var kubevirtDoc map[string]any
	var localPathNS map[string]any
	var arkCoreDeploy map[string]any
	var systemReleaseCRD map[string]any

	err := filepath.WalkDir(bootstrapDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || (filepath.Ext(p) != ".yaml" && filepath.Ext(p) != ".yml") {
			return nil
		}
		relDirRaw, relErr := filepath.Rel(repoRoot, filepath.Dir(p))
		if relErr != nil {
			return relErr
		}
		relDir := normalizeBootstrapRelPath(relDirRaw)
		docs, err := ParseYAMLDocuments(p)
		if err != nil {
			return err
		}
		for _, doc := range docs {
			apiVer, _ := doc["apiVersion"].(string)
			kind, _ := doc["kind"].(string)
			meta := nestedMap(doc, "metadata")
			name, _ := meta["name"].(string)
			ns, _ := meta["namespace"].(string)

			switch {
			case kind == "Secret":
				return fmt.Errorf("%s (%s): hardcoded Secret not permitted in bootstrap Git repo", p, name)
			case kind == "PersistentVolumeClaim":
				hasPVC[relDir] = true
			case kind == "HelmRelease" && strings.Contains(apiVer, "helm.toolkit.fluxcd.io/"):
				if sus, ok := nestedBool(doc, "spec", "suspend"); ok && sus {
					hasSuspendedHelmRelease[relDir] = true
				}
			case kind == "Namespace" && name == "local-path-storage":
				localPathNS = doc
			case kind == "Deployment" && name == "ark-control-plane":
				arkCoreDeploy = doc
			case kind == "CustomResourceDefinition" && strings.HasPrefix(apiVer, "apiextensions.k8s.io/") && name == "systemreleases.ark.cloudos.io":
				systemReleaseCRD = doc
			case kind == "Role" && strings.HasPrefix(apiVer, "rbac.authorization.k8s.io/") && ns == "flux-system":
				fluxRoles[name] = doc
			case kind == "RoleBinding" && strings.HasPrefix(apiVer, "rbac.authorization.k8s.io/") && ns == "flux-system":
				fluxRoleBindings[name] = doc
			case kind == "Kustomization" && strings.HasPrefix(apiVer, "kustomize.toolkit.fluxcd.io/"):
				kustomizations[name] = doc
				ksKey := kustomizationKey(ns, name)
				kustomizationsByKey[ksKey] = doc
				childKustomizations[relDir] = append(childKustomizations[relDir], ksKey)
			case kind == "Receiver" && strings.HasPrefix(apiVer, "notification.toolkit.fluxcd.io/"):
				receivers[name] = doc
			case kind == "GitRepository" && strings.HasPrefix(apiVer, "source.toolkit.fluxcd.io/"):
				gitRepos[name] = doc
			case kind == "KubeVirt" && strings.HasPrefix(apiVer, "kubevirt.io/"):
				kubevirtDoc = doc
			}

			if strings.Contains(apiVer, "toolkit.fluxcd.io/") && kind != "Receiver" {
				intervalStr := nestedString(doc, "spec", "interval")
				if intervalStr == "" {
					return fmt.Errorf("%s (%s/%s): missing spec.interval", p, kind, name)
				}
				dur, err := time.ParseDuration(intervalStr)
				if err != nil {
					return fmt.Errorf("%s (%s/%s): invalid interval %q: %w", p, kind, name, intervalStr, err)
				}
				if dur < 12*time.Hour {
					return fmt.Errorf("%s (%s/%s): interval %s < 12h risks periodic resync storm", p, kind, name, intervalStr)
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	stages := []struct {
		name      string
		dep       string
		checkRefs []string
	}{
		{name: "ark-stage-0-cni", dep: "", checkRefs: []string{"kube-ovn-controller", "ovs-ovn"}},
		{name: "ark-stage-1-csi-git", dep: "ark-stage-0-cni", checkRefs: []string{"local-path-provisioner"}},
		{name: "ark-stage-2-kubevirt", dep: "ark-stage-1-csi-git", checkRefs: []string{"virt-operator", "virt-handler", "cdi-operator"}},
		{name: "ark-stage-3-ark-core", dep: "ark-stage-2-kubevirt", checkRefs: []string{"ark-control-plane", "ark-web-console"}},
	}

	for _, st := range stages {
		doc, ok := kustomizations[st.name]
		if !ok {
			return fmt.Errorf("missing Flux Kustomization %s", st.name)
		}
		deps := dependencyNames(doc)
		if st.dep == "" {
			if len(deps) != 0 {
				return fmt.Errorf("%s must not have dependsOn, got %v", st.name, deps)
			}
		} else {
			if len(deps) != 1 || deps[0] != st.dep {
				return fmt.Errorf("%s must depend strictly on [%s], got %v", st.name, st.dep, deps)
			}
		}
		checks := healthCheckNames(doc)
		for _, req := range st.checkRefs {
			if !checks[req] {
				return fmt.Errorf("%s missing healthCheck for %s", st.name, req)
			}
		}
	}

	for _, noWaitStage := range []struct {
		name   string
		reason string
	}{
		{name: "ark-stage-1-csi-git", reason: "avoid WaitForFirstConsumer deadlock"},
		{name: "ark-stage-3-ark-core", reason: "avoid parent-child Kustomization readiness deadlock"},
	} {
		if stageKS, ok := kustomizations[noWaitStage.name]; ok {
			if waitVal, hasWait := nestedBool(stageKS, "spec", "wait"); !hasWait || waitVal {
				return fmt.Errorf("%s spec.wait must be false to %s", noWaitStage.name, noWaitStage.reason)
			}
		}
	}

	if err := validateKustomizationWaitAndCycles(kustomizationsByKey, hasPVC, hasSuspendedHelmRelease, childKustomizations); err != nil {
		return err
	}

	if localPathNS == nil {
		return fmt.Errorf("missing Namespace local-path-storage")
	}
	psaLabels := nestedMap(localPathNS, "metadata", "labels")
	for _, want := range []struct {
		key string
		val string
	}{
		{key: "pod-security.kubernetes.io/enforce", val: "privileged"},
		{key: "pod-security.kubernetes.io/audit", val: "baseline"},
		{key: "pod-security.kubernetes.io/warn", val: "baseline"},
	} {
		if got, _ := psaLabels[want.key].(string); got != want.val {
			return fmt.Errorf("Namespace local-path-storage %s = %q, want %s", want.key, got, want.val)
		}
	}

	if err := validateControlPlaneTLSManifest(arkCoreDeploy, fluxRoles["ark-git-ca-sync"], fluxRoleBindings["ark-git-ca-sync"]); err != nil {
		return err
	}
	if err := validateSystemReleaseCRD(systemReleaseCRD); err != nil {
		return err
	}
	if err := validateFluxKustomizationReaderRBAC(fluxRoles["ark-flux-kustomization-reader"], fluxRoleBindings["ark-flux-kustomization-reader"]); err != nil {
		return err
	}

	stateRepo, ok := gitRepos["ark-state-git"]
	if !ok {
		return fmt.Errorf("missing Flux GitRepository ark-state-git")
	}
	if _, hasInsecure := nestedMap(stateRepo, "spec")["insecure"]; hasInsecure {
		return fmt.Errorf("ark-state-git must not set unsupported spec.insecure in Flux source v1 CRD")
	}
	expectedURL := "https://ark-control-plane.ark-system.svc.cluster.local:8443/internal/git/state.git"
	if got := nestedString(stateRepo, "spec", "url"); got != expectedURL {
		return fmt.Errorf("ark-state-git url = %q, want %q", got, expectedURL)
	}
	if nestedString(stateRepo, "spec", "secretRef", "name") == "" {
		return fmt.Errorf("ark-state-git missing spec.secretRef.name")
	}

	if kubevirtDoc == nil {
		return fmt.Errorf("missing KubeVirt CR")
	}
	if evict := nestedString(kubevirtDoc, "spec", "configuration", "evictionStrategy"); evict != "LiveMigrate" {
		return fmt.Errorf("KubeVirt spec.configuration.evictionStrategy = %q, want LiveMigrate", evict)
	}
	if useEmu, ok := nestedBool(kubevirtDoc, "spec", "configuration", "developerConfiguration", "useEmulation"); !ok || !useEmu {
		return fmt.Errorf("KubeVirt spec.configuration.developerConfiguration.useEmulation must be true")
	}

	tenantsKS, ok := kustomizations["ark-tenants"]
	if !ok {
		return fmt.Errorf("missing Kustomization ark-tenants")
	}
	if p := nestedString(tenantsKS, "spec", "path"); p != "./tenants" {
		return fmt.Errorf("ark-tenants spec.path = %q, want ./tenants", p)
	}

	staticKS, ok := kustomizations["ark-static-infra"]
	if !ok {
		return fmt.Errorf("missing Kustomization ark-static-infra")
	}
	staticAnnotations := nestedMap(staticKS, "metadata", "annotations")
	if gate, _ := staticAnnotations["ark.cloudos.io/system-release-gate"].(string); gate != "core/system-release.yaml" {
		return fmt.Errorf("ark-static-infra missing system-release-gate annotation core/system-release.yaml")
	}

	rx, ok := receivers["ark-tenant-webhook"]
	if !ok {
		return fmt.Errorf("missing Flux Receiver ark-tenant-webhook")
	}
	rxResources := nestedSlice(rx, "spec", "resources")
	if len(rxResources) != 1 {
		return fmt.Errorf("ark-tenant-webhook must target exactly 1 Kustomization (ark-tenants), got %d", len(rxResources))
	}
	targetMap, _ := rxResources[0].(map[string]any)
	if targetKind, _ := targetMap["kind"].(string); targetKind != "Kustomization" {
		return fmt.Errorf("ark-tenant-webhook target kind = %q, want Kustomization", targetKind)
	}
	if targetName, _ := targetMap["name"].(string); targetName != "ark-tenants" {
		return fmt.Errorf("ark-tenant-webhook target name = %q, want ark-tenants", targetName)
	}

	if err := validateStateTemplate(repoRoot); err != nil {
		return err
	}
	return nil
}

func kustomizationKey(ns, name string) string {
	trimmedNS := strings.TrimSpace(ns)
	if trimmedNS == "" {
		trimmedNS = "flux-system"
	}
	return trimmedNS + "/" + strings.TrimSpace(name)
}

func validateKustomizationWaitAndCycles(
	kustomizationsByKey map[string]map[string]any,
	hasPVC map[string]bool,
	hasSuspendedHelmRelease map[string]bool,
	childKustomizations map[string][]string,
) error {
	keys := make([]string, 0, len(kustomizationsByKey))
	for ksKey := range kustomizationsByKey {
		keys = append(keys, ksKey)
	}
	sort.Strings(keys)

	edges := make(map[string][]string, len(kustomizationsByKey))
	for _, ksKey := range keys {
		doc := kustomizationsByKey[ksKey]
		ksNS, _, _ := strings.Cut(ksKey, "/")
		for _, depKey := range dependencyKeys(doc, ksNS) {
			edges[ksKey] = append(edges[ksKey], depKey)
		}

		waitVal, hasWait := nestedBool(doc, "spec", "wait")
		if hasWait && waitVal {
			normPath := normalizeBootstrapRelPath(nestedString(doc, "spec", "path"))
			srcName := nestedString(doc, "spec", "sourceRef", "name")
			if srcName == "ark-bootstrap" || strings.HasPrefix(normPath, "./bootstrap") {
				for dir, flag := range hasPVC {
					if flag && pathContainsDirOrSubdir(normPath, dir) {
						return fmt.Errorf("Kustomization %s sets wait=true on path %s containing PersistentVolumeClaim (%s)", ksKey, normPath, dir)
					}
				}
				for dir, flag := range hasSuspendedHelmRelease {
					if flag && pathContainsDirOrSubdir(normPath, dir) {
						return fmt.Errorf("Kustomization %s sets wait=true on path %s containing suspended HelmRelease (%s)", ksKey, normPath, dir)
					}
				}
				var childDirs []string
				for dir := range childKustomizations {
					if pathContainsDirOrSubdir(normPath, dir) {
						childDirs = append(childDirs, dir)
					}
				}
				sort.Strings(childDirs)
				for _, dir := range childDirs {
					for _, childKey := range childKustomizations[dir] {
						if childKey != ksKey {
							return fmt.Errorf("Kustomization %s sets wait=true on path %s containing child Kustomization %s", ksKey, normPath, childKey)
						}
					}
				}
			}
			continue
		}

		for _, hcKey := range healthCheckKustomizationKeys(doc, ksNS) {
			edges[ksKey] = append(edges[ksKey], hcKey)
		}
	}

	for _, ksKey := range keys {
		doc := kustomizationsByKey[ksKey]
		waitVal, hasWait := nestedBool(doc, "spec", "wait")
		if !hasWait || !waitVal {
			continue
		}
		normPath := normalizeBootstrapRelPath(nestedString(doc, "spec", "path"))
		srcName := nestedString(doc, "spec", "sourceRef", "name")
		if srcName != "ark-bootstrap" && !strings.HasPrefix(normPath, "./bootstrap") {
			continue
		}
		for dir, children := range childKustomizations {
			if pathContainsDirOrSubdir(normPath, dir) {
				for _, childKey := range children {
					if childKey != ksKey {
						edges[ksKey] = append(edges[ksKey], childKey)
					}
				}
			}
		}
	}

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(kustomizationsByKey))
	var dfs func(node string, stack []string) error
	dfs = func(node string, stack []string) error {
		switch state[node] {
		case visiting:
			return fmt.Errorf("bootstrap Kustomization dependency cycle detected: %s -> %s", strings.Join(stack, " -> "), node)
		case visited:
			return nil
		}
		state[node] = visiting
		nextStack := append(stack, node)
		deps := append([]string(nil), edges[node]...)
		sort.Strings(deps)
		for _, dep := range deps {
			if err := dfs(dep, nextStack); err != nil {
				return err
			}
		}
		state[node] = visited
		return nil
	}
	for _, ksKey := range keys {
		if err := dfs(ksKey, nil); err != nil {
			return err
		}
	}
	return nil
}

func validateControlPlaneTLSManifest(deploy, caRole, caRoleBinding map[string]any) error {
	if deploy == nil {
		return fmt.Errorf("missing Deployment ark-control-plane")
	}
	podSpec := nestedMap(deploy, "spec", "template", "spec")
	var cpContainer map[string]any
	for _, raw := range nestedSlice(podSpec, "containers") {
		if c, ok := raw.(map[string]any); ok {
			if n, _ := c["name"].(string); n == "ark-control-plane" {
				cpContainer = c
				break
			}
		}
	}
	if cpContainer == nil {
		return fmt.Errorf("Deployment ark-control-plane missing container ark-control-plane")
	}
	argsRaw, _ := cpContainer["args"].([]any)
	argsSet := stringSetFromSlice(argsRaw)
	for _, reqArg := range []string{"--tls-cert=/etc/ark/tls/tls.crt", "--tls-key=/etc/ark/tls/tls.key"} {
		if !argsSet[reqArg] {
			return fmt.Errorf("ark-control-plane container missing required arg %s", reqArg)
		}
	}
	var tlsVolName string
	mountsRaw, _ := cpContainer["volumeMounts"].([]any)
	for _, raw := range mountsRaw {
		if m, ok := raw.(map[string]any); ok {
			if mp, _ := m["mountPath"].(string); mp == "/etc/ark/tls" {
				tlsVolName, _ = m["name"].(string)
				break
			}
		}
	}
	if tlsVolName == "" {
		return fmt.Errorf("ark-control-plane container missing volumeMount at /etc/ark/tls")
	}

	volumesByName := make(map[string]map[string]any)
	for _, raw := range nestedSlice(podSpec, "volumes") {
		if v, ok := raw.(map[string]any); ok {
			if vn, _ := v["name"].(string); vn != "" {
				volumesByName[vn] = v
			}
		}
	}

	mainVol := volumesByName[tlsVolName]
	if mainVol == nil {
		return fmt.Errorf("Deployment ark-control-plane missing volume %q", tlsVolName)
	}
	_, isEmptyDir := mainVol["emptyDir"].(map[string]any)
	if !isEmptyDir {
		return fmt.Errorf("Deployment ark-control-plane volume %q must use emptyDir synced by initContainer tls-sync", tlsVolName)
	}

	secretVol := volumesByName["control-plane-tls"]
	if secretVol == nil || nestedString(secretVol, "secret", "secretName") != "ark-control-plane-tls" {
		return fmt.Errorf("Deployment ark-control-plane missing volume control-plane-tls referencing secret ark-control-plane-tls")
	}
	if opt, ok := nestedBool(secretVol, "secret", "optional"); !ok || !opt {
		return fmt.Errorf("Deployment ark-control-plane volume control-plane-tls must set secret.optional=true for v0.2.1 upgrade compatibility")
	}

	var syncInit map[string]any
	for _, raw := range nestedSlice(podSpec, "initContainers") {
		if c, ok := raw.(map[string]any); ok {
			if n, _ := c["name"].(string); n == "tls-sync" {
				syncInit = c
				break
			}
		}
	}
	if syncInit == nil {
		return fmt.Errorf("Deployment ark-control-plane missing initContainer tls-sync")
	}
	img, _ := syncInit["image"].(string)
	if !strings.HasPrefix(img, "ghcr.io/ark-cloud-repo/ark-control-plane:") {
		return fmt.Errorf("initContainer tls-sync image %q must use ghcr.io/ark-cloud-repo/ark-control-plane", img)
	}
	podFSGroup, hasFSGroup := nestedInt(podSpec, "securityContext", "fsGroup")
	if !hasFSGroup || podFSGroup != 65532 {
		return fmt.Errorf("Deployment ark-control-plane pod securityContext.fsGroup must be 65532, got %v", podFSGroup)
	}
	initNonRoot, hasInitNonRoot := nestedBool(syncInit, "securityContext", "runAsNonRoot")
	initUID, hasInitUID := nestedInt(syncInit, "securityContext", "runAsUser")
	initGID, hasInitGID := nestedInt(syncInit, "securityContext", "runAsGroup")
	if !hasInitNonRoot || !initNonRoot || !hasInitUID || initUID != 65532 || !hasInitGID || initGID != 65532 {
		return fmt.Errorf("initContainer tls-sync must run as non-root 65532:65532")
	}
	initArgsRaw, _ := syncInit["args"].([]any)
	initArgs := stringSetFromSlice(initArgsRaw)
	for _, reqArg := range []string{
		"--mode=kubernetes",
		"--tls-sync-only",
		"--tls-secret-dir=/etc/ark/tls-secret",
		"--tls-pvc-dir=/var/lib/ark/tls",
		"--tls-out-dir=/etc/ark/tls",
	} {
		if !initArgs[reqArg] {
			return fmt.Errorf("initContainer tls-sync missing required arg %s", reqArg)
		}
	}
	hasNodeIPEnv := false
	for _, raw := range nestedSlice(syncInit, "env") {
		if e, ok := raw.(map[string]any); ok && e["name"] == "ARK_NODE_IP" {
			hasNodeIPEnv = true
			break
		}
	}
	if !hasNodeIPEnv {
		return fmt.Errorf("initContainer tls-sync missing ARK_NODE_IP env")
	}
	initMounts := make(map[string]bool)
	for _, raw := range nestedSlice(syncInit, "volumeMounts") {
		if m, ok := raw.(map[string]any); ok {
			if vn, _ := m["name"].(string); vn != "" {
				initMounts[vn] = true
			}
		}
	}
	for _, reqVol := range []string{"control-plane-tls", "state-git", tlsVolName} {
		if !initMounts[reqVol] {
			return fmt.Errorf("initContainer tls-sync missing volumeMount %s", reqVol)
		}
	}

	if err := validateGitCASyncRBAC(caRole, caRoleBinding); err != nil {
		return err
	}
	return nil
}

func validateSystemReleaseCRD(crd map[string]any) error {
	if crd == nil {
		return fmt.Errorf("missing CustomResourceDefinition systemreleases.ark.cloudos.io")
	}
	if got := nestedString(crd, "spec", "group"); got != "ark.cloudos.io" {
		return fmt.Errorf("SystemRelease CRD group = %q, want ark.cloudos.io", got)
	}
	if got := nestedString(crd, "spec", "names", "kind"); got != "SystemRelease" {
		return fmt.Errorf("SystemRelease CRD kind = %q, want SystemRelease", got)
	}
	if got := nestedString(crd, "spec", "scope"); got != "Namespaced" {
		return fmt.Errorf("SystemRelease CRD scope = %q, want Namespaced", got)
	}
	hasV1 := false
	for _, raw := range nestedSlice(crd, "spec", "versions") {
		if v, ok := raw.(map[string]any); ok {
			if v["name"] == "v1" && v["served"] == true && v["storage"] == true {
				hasV1 = true
				break
			}
		}
	}
	if !hasV1 {
		return fmt.Errorf("SystemRelease CRD missing served+storage v1 version")
	}
	return nil
}

func nestedInt(m map[string]any, keys ...string) (int64, bool) {
	if len(keys) == 0 {
		return 0, false
	}
	cur := m
	for _, k := range keys[:len(keys)-1] {
		nxt, ok := cur[k].(map[string]any)
		if !ok {
			return 0, false
		}
		cur = nxt
	}
	v, ok := cur[keys[len(keys)-1]]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		return int64(n), true
	default:
		return 0, false
	}
}

func validateGitCASyncRBAC(roleDoc, bindingDoc map[string]any) error {
	if roleDoc == nil {
		return fmt.Errorf("missing Role flux-system/ark-git-ca-sync for tls-sync Flux CA patch")
	}
	rules := nestedSlice(roleDoc, "rules")
	if len(rules) == 0 {
		return fmt.Errorf("Role flux-system/ark-git-ca-sync must define least-privilege rules")
	}
	seenGet := false
	seenPatch := false
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("Role flux-system/ark-git-ca-sync invalid rule entry")
		}
		resSet := stringSetFromSlice(sliceFromMap(rule, "resources"))
		if len(resSet) != 1 || !resSet["secrets"] {
			return fmt.Errorf("Role flux-system/ark-git-ca-sync resources must be strictly [secrets]")
		}
		nameSet := stringSetFromSlice(sliceFromMap(rule, "resourceNames"))
		if len(nameSet) != 1 || !nameSet["ark-git-internal-token"] {
			return fmt.Errorf("Role flux-system/ark-git-ca-sync resourceNames must be strictly [ark-git-internal-token]")
		}
		for _, v := range sliceFromMap(rule, "verbs") {
			vs, _ := v.(string)
			switch vs {
			case "get":
				seenGet = true
			case "patch":
				seenPatch = true
			default:
				return fmt.Errorf("Role flux-system/ark-git-ca-sync forbids verb %q", vs)
			}
		}
	}
	if !seenGet || !seenPatch {
		return fmt.Errorf("Role flux-system/ark-git-ca-sync must allow get and patch")
	}

	if bindingDoc == nil {
		return fmt.Errorf("missing RoleBinding flux-system/ark-git-ca-sync")
	}
	if nestedString(bindingDoc, "roleRef", "kind") != "Role" || nestedString(bindingDoc, "roleRef", "name") != "ark-git-ca-sync" {
		return fmt.Errorf("RoleBinding flux-system/ark-git-ca-sync must reference Role/ark-git-ca-sync")
	}
	bound := false
	for _, raw := range nestedSlice(bindingDoc, "subjects") {
		if sub, ok := raw.(map[string]any); ok {
			if sub["kind"] == "ServiceAccount" && sub["name"] == "ark-control-plane" && sub["namespace"] == "ark-system" {
				bound = true
				break
			}
		}
	}
	if !bound {
		return fmt.Errorf("RoleBinding flux-system/ark-git-ca-sync must bind ServiceAccount ark-system/ark-control-plane")
	}
	return nil
}

func validateFluxKustomizationReaderRBAC(roleDoc, bindingDoc map[string]any) error {
	if roleDoc == nil {
		return fmt.Errorf("missing Role flux-system/ark-flux-kustomization-reader")
	}
	var hasKustomizationRule bool
	for _, raw := range nestedSlice(roleDoc, "rules") {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		groups := stringSetFromSlice(sliceFromMap(rule, "apiGroups"))
		resources := stringSetFromSlice(sliceFromMap(rule, "resources"))
		verbs := stringSetFromSlice(sliceFromMap(rule, "verbs"))
		if groups["kustomize.toolkit.fluxcd.io"] && resources["kustomizations"] && verbs["get"] && verbs["list"] && verbs["watch"] {
			hasKustomizationRule = true
		}
	}
	if !hasKustomizationRule {
		return fmt.Errorf("Role flux-system/ark-flux-kustomization-reader must grant get/list/watch on kustomize.toolkit.fluxcd.io kustomizations")
	}
	if bindingDoc == nil {
		return fmt.Errorf("missing RoleBinding flux-system/ark-flux-kustomization-reader")
	}
	if nestedString(bindingDoc, "roleRef", "kind") != "Role" || nestedString(bindingDoc, "roleRef", "name") != "ark-flux-kustomization-reader" {
		return fmt.Errorf("RoleBinding flux-system/ark-flux-kustomization-reader must reference Role/ark-flux-kustomization-reader")
	}
	bound := false
	for _, raw := range nestedSlice(bindingDoc, "subjects") {
		if sub, ok := raw.(map[string]any); ok {
			if sub["kind"] == "ServiceAccount" && sub["name"] == "ark-control-plane" && sub["namespace"] == "ark-system" {
				bound = true
				break
			}
		}
	}
	if !bound {
		return fmt.Errorf("RoleBinding flux-system/ark-flux-kustomization-reader must bind ServiceAccount ark-system/ark-control-plane")
	}
	return nil
}

func sliceFromMap(m map[string]any, key string) []any {
	val, _ := m[key].([]any)
	return val
}

func validateStateTemplate(repoRoot string) error {
	relDocs, err := ParseYAMLDocuments(filepath.Join(repoRoot, "state-template", "core", "system-release.yaml"))
	if err != nil {
		return err
	}
	rel := relDocs[0]
	if api, _ := rel["apiVersion"].(string); api != "ark.cloudos.io/v1" {
		return fmt.Errorf("system-release.yaml apiVersion = %q, want ark.cloudos.io/v1", api)
	}
	if kind, _ := rel["kind"].(string); kind != "SystemRelease" {
		return fmt.Errorf("system-release.yaml kind = %q, want SystemRelease", kind)
	}
	if ver := nestedString(rel, "spec", "version"); ver != "1.0.0" {
		return fmt.Errorf("system-release.yaml spec.version = %q, want 1.0.0", ver)
	}

	storageDocs, err := ParseYAMLDocuments(filepath.Join(repoRoot, "state-template", "adapters", "storage.yaml"))
	if err != nil {
		return err
	}
	if active := nestedString(storageDocs[0], "spec", "activeCSI"); active != "local-path" {
		return fmt.Errorf("storage.yaml spec.activeCSI = %q, want local-path", active)
	}

	pluginDocs, err := ParseYAMLDocuments(filepath.Join(repoRoot, "state-template", "plugins", "registry.yaml"))
	if err != nil {
		return err
	}
	pluginStates := make(map[string]bool)
	for _, item := range nestedSlice(pluginDocs[0], "spec", "plugins") {
		if m, ok := item.(map[string]any); ok {
			id, _ := m["id"].(string)
			en, _ := m["enabled"].(bool)
			pluginStates[id] = en
		}
	}
	if !pluginStates["ext-dns-dhcp"] || pluginStates["faas-kata"] || pluginStates["ai-jev-mcp"] {
		return fmt.Errorf("plugins/registry.yaml unexpected plugin states: %+v", pluginStates)
	}

	tenantsDir := filepath.Join(repoRoot, "state-template", "tenants")
	var dummyManifests []string
	if err := filepath.WalkDir(tenantsDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".yaml" || ext == ".yml" {
			dummyManifests = append(dummyManifests, p)
		}
		return nil
	}); err != nil {
		return err
	}
	if len(dummyManifests) > 0 {
		return fmt.Errorf("state-template/tenants must be empty on fresh cluster, found %v", dummyManifests)
	}
	return nil
}

func dependencyNames(doc map[string]any) []string {
	var out []string
	for _, item := range nestedSlice(doc, "spec", "dependsOn") {
		if m, ok := item.(map[string]any); ok {
			if n, ok := m["name"].(string); ok && n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

func dependencyKeys(doc map[string]any, defaultNS string) []string {
	var out []string
	for _, item := range nestedSlice(doc, "spec", "dependsOn") {
		if m, ok := item.(map[string]any); ok {
			n, _ := m["name"].(string)
			ns, _ := m["namespace"].(string)
			if strings.TrimSpace(n) == "" {
				continue
			}
			if strings.TrimSpace(ns) == "" {
				ns = defaultNS
			}
			out = append(out, kustomizationKey(ns, n))
		}
	}
	return out
}

func healthCheckKustomizationKeys(doc map[string]any, defaultNS string) []string {
	var out []string
	for _, item := range nestedSlice(doc, "spec", "healthChecks") {
		if m, ok := item.(map[string]any); ok {
			kind, _ := m["kind"].(string)
			n, _ := m["name"].(string)
			ns, _ := m["namespace"].(string)
			if !strings.EqualFold(strings.TrimSpace(kind), "Kustomization") || strings.TrimSpace(n) == "" {
				continue
			}
			if strings.TrimSpace(ns) == "" {
				ns = defaultNS
			}
			out = append(out, kustomizationKey(ns, n))
		}
	}
	return out
}

func healthCheckNames(doc map[string]any) map[string]bool {
	out := make(map[string]bool)
	for _, item := range nestedSlice(doc, "spec", "healthChecks") {
		if m, ok := item.(map[string]any); ok {
			if n, ok := m["name"].(string); ok && n != "" {
				out[n] = true
			}
		}
	}
	return out
}

func nestedMap(doc map[string]any, keys ...string) map[string]any {
	cur := doc
	for _, k := range keys {
		if cur == nil {
			return nil
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func nestedSlice(doc map[string]any, keys ...string) []any {
	if len(keys) == 0 {
		return nil
	}
	parent := nestedMap(doc, keys[:len(keys)-1]...)
	if parent == nil {
		return nil
	}
	val, _ := parent[keys[len(keys)-1]].([]any)
	return val
}

func nestedString(doc map[string]any, keys ...string) string {
	if len(keys) == 0 {
		return ""
	}
	parent := nestedMap(doc, keys[:len(keys)-1]...)
	if parent == nil {
		return ""
	}
	s, _ := parent[keys[len(keys)-1]].(string)
	return s
}

func nestedBool(doc map[string]any, keys ...string) (bool, bool) {
	if len(keys) == 0 {
		return false, false
	}
	parent := nestedMap(doc, keys[:len(keys)-1]...)
	if parent == nil {
		return false, false
	}
	b, ok := parent[keys[len(keys)-1]].(bool)
	return b, ok
}
