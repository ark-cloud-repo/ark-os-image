package dagverify

import (
	"fmt"
	"strings"
	"time"
)

func validatePluginHarnessContracts(
	namespaces map[string]map[string]any,
	helmRepos map[string]map[string]any,
	kustomizations map[string]map[string]any,
	namespacedRoles map[string]map[string]any,
	namespacedRoleBindings map[string]map[string]any,
) error {
	nsDoc := namespaces["ark-plugins"]
	if nsDoc == nil {
		return fmt.Errorf("missing Namespace ark-plugins")
	}
	labels := nestedMap(nsDoc, "metadata", "labels")
	if got, _ := labels["ark.cloudos.io/managed"].(string); got != "true" {
		return fmt.Errorf("Namespace ark-plugins missing ark.cloudos.io/managed=true")
	}
	for _, key := range []string{
		"pod-security.kubernetes.io/enforce",
		"pod-security.kubernetes.io/audit",
		"pod-security.kubernetes.io/warn",
	} {
		if got, _ := labels[key].(string); got != "baseline" {
			return fmt.Errorf("Namespace ark-plugins %s = %q, want baseline", key, got)
		}
	}
	anns := nestedMap(nsDoc, "metadata", "annotations")
	if got, _ := anns["kustomize.toolkit.fluxcd.io/prune"].(string); got != "disabled" {
		return fmt.Errorf("Namespace ark-plugins prune annotation = %q, want disabled", got)
	}

	repo := helmRepos[kustomizationKey("flux-system", "ark-official-plugins")]
	if repo == nil {
		return fmt.Errorf("missing HelmRepository flux-system/ark-official-plugins")
	}
	if typ := nestedString(repo, "spec", "type"); typ != "oci" {
		return fmt.Errorf("HelmRepository ark-official-plugins spec.type = %q, want oci", typ)
	}
	if url := nestedString(repo, "spec", "url"); url != "oci://ghcr.io/ark-cloud-repo/charts" {
		return fmt.Errorf("HelmRepository ark-official-plugins spec.url = %q, want oci://ghcr.io/ark-cloud-repo/charts", url)
	}

	ks := kustomizations["ark-plugins"]
	if ks == nil {
		return fmt.Errorf("missing Kustomization flux-system/ark-plugins")
	}
	deps := dependencyNames(ks)
	if len(deps) != 1 || deps[0] != "ark-stage-3-ark-core" {
		return fmt.Errorf("Kustomization ark-plugins dependsOn = %v, want [ark-stage-3-ark-core]", deps)
	}
	if p := nestedString(ks, "spec", "path"); p != "./plugins" {
		return fmt.Errorf("Kustomization ark-plugins spec.path = %q, want ./plugins", p)
	}
	if prune, ok := nestedBool(ks, "spec", "prune"); !ok || !prune {
		return fmt.Errorf("Kustomization ark-plugins spec.prune must be true")
	}
	if wait, ok := nestedBool(ks, "spec", "wait"); !ok || wait {
		return fmt.Errorf("Kustomization ark-plugins spec.wait must be false")
	}
	if err := validateBoundedKustomizationTimeout("ark-plugins", ks, 10*time.Minute); err != nil {
		return err
	}
	if nestedString(ks, "spec", "sourceRef", "kind") != "GitRepository" || nestedString(ks, "spec", "sourceRef", "name") != "ark-state-git" {
		return fmt.Errorf("Kustomization ark-plugins sourceRef must target GitRepository/ark-state-git")
	}

	roleKey := kustomizationKey("ark-plugins", "ark-plugins-manager")
	role := namespacedRoles[roleKey]
	if role == nil {
		return fmt.Errorf("missing Role ark-plugins/ark-plugins-manager")
	}
	var hasSecrets, hasPodsServices, hasHelmReleases, hasArkFunctions bool
	for _, raw := range nestedSlice(role, "rules") {
		rule, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("Role ark-plugins/ark-plugins-manager contains non-object rule")
		}
		groups := stringSetFromSlice(sliceFromMap(rule, "apiGroups"))
		resources := stringSetFromSlice(sliceFromMap(rule, "resources"))
		verbs := stringSetFromSlice(sliceFromMap(rule, "verbs"))
		for v := range verbs {
			if strings.Contains(v, "*") {
				return fmt.Errorf("Role ark-plugins/ark-plugins-manager forbids wildcard verb %q", v)
			}
		}
		for r := range resources {
			if strings.Contains(r, "*") {
				return fmt.Errorf("Role ark-plugins/ark-plugins-manager forbids wildcard resource %q", r)
			}
		}
		switch {
		case stringSetExact(groups, "") && stringSetExact(resources, "secrets") && stringSetExact(verbs, "get", "list", "watch", "create", "update", "patch", "delete"):
			hasSecrets = true
		case stringSetExact(groups, "") && stringSetExact(resources, "pods", "services") && stringSetExact(verbs, "get", "list", "watch"):
			hasPodsServices = true
		case stringSetExact(groups, "helm.toolkit.fluxcd.io") && stringSetExact(resources, "helmreleases") && stringSetExact(verbs, "get", "list", "watch", "patch", "delete"):
			hasHelmReleases = true
		case stringSetExact(groups, "faas.ark.cloudos.io") && stringSetExact(resources, "arkfunctions") && stringSetExact(verbs, "get", "list", "watch"):
			hasArkFunctions = true
		default:
			return fmt.Errorf("Role ark-plugins/ark-plugins-manager unexpected rule groups=%v resources=%v verbs=%v", sliceFromMap(rule, "apiGroups"), sliceFromMap(rule, "resources"), sliceFromMap(rule, "verbs"))
		}
	}
	if !hasSecrets || !hasPodsServices || !hasHelmReleases || !hasArkFunctions {
		return fmt.Errorf("Role ark-plugins/ark-plugins-manager missing required least-privilege rules")
	}

	return validateSingleControlPlaneRoleBinding("RoleBinding ark-plugins/ark-plugins-manager", "Role", "ark-plugins-manager", namespacedRoleBindings[roleKey])
}
