package installer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestCreateModeGeneratesInitConfigWithHashedSecrets(t *testing.T) {
	plainPassword := "ArkSuperSecret#2026!"
	secrets, err := GenerateClusterSecrets(plainPassword)
	if err != nil {
		t.Fatalf("GenerateClusterSecrets: %v", err)
	}
	if len(secrets.GitAuthToken) != 64 || len(secrets.WebhookToken) != 64 || len(secrets.JWTSecret) != 64 {
		t.Fatalf("expected 64-char hex 256-bit tokens, got lens %d/%d/%d", len(secrets.GitAuthToken), len(secrets.WebhookToken), len(secrets.JWTSecret))
	}
	if !strings.HasPrefix(secrets.AdminPasswordHash, "pbkdf2_sha256$100000$") {
		t.Fatalf("unexpected password hash format: %q", secrets.AdminPasswordHash)
	}
	if !VerifyPasswordPBKDF2(plainPassword, secrets.AdminPasswordHash) {
		t.Fatalf("VerifyPasswordPBKDF2 failed for valid password")
	}
	if VerifyPasswordPBKDF2("wrong-password", secrets.AdminPasswordHash) {
		t.Fatalf("VerifyPasswordPBKDF2 accepted wrong password")
	}

	cfg := InstallerConfig{
		Mode:           "create",
		Role:           "all-in-one",
		StorageProfile: "lite",
		Disk:           "/dev/vda",
		Hostname:       "ark-ctrl-01",
		NetworkMode:    "static",
		IPCIDR:         "192.168.10.20/24",
		Gateway:        "192.168.10.1",
		DNS:            "1.1.1.1",
		ClusterName:    "ark-prod",
		AdminPassword:  plainPassword,
	}
	raw, err := BuildCreateMachineConfig(cfg, secrets)
	if err != nil {
		t.Fatalf("BuildCreateMachineConfig: %v", err)
	}

	rawStr := string(raw)
	if strings.Contains(rawStr, plainPassword) {
		t.Fatalf("machine config leaked plaintext admin password")
	}

	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal machine config: %v", err)
	}

	if ver, _ := doc["version"].(string); ver != "v1alpha1" {
		t.Fatalf("version = %q, want v1alpha1", ver)
	}
	machine, _ := doc["machine"].(map[string]any)
	if mType, _ := machine["type"].(string); mType != "init" {
		t.Fatalf("machine.type = %q, want init", mType)
	}
	installMap, _ := machine["install"].(map[string]any)
	if img, _ := installMap["image"].(string); img != TalosInstallerImage {
		t.Fatalf("machine.install.image = %q, want %q", img, TalosInstallerImage)
	}
	nodeLabels, _ := machine["nodeLabels"].(map[string]any)
	if roleLabel, _ := nodeLabels["kube-ovn/role"].(string); roleLabel != "master" {
		t.Fatalf("machine.nodeLabels[kube-ovn/role] = %q, want master", roleLabel)
	}
	kubeletMap, _ := machine["kubelet"].(map[string]any)
	extraMounts, _ := kubeletMap["extraMounts"].([]any)
	foundOVSConfig := false
	for _, em := range extraMounts {
		m, _ := em.(map[string]any)
		if m["destination"] == "/opt/ovs-config" && m["source"] == "/var/lib/ovs-config" {
			foundOVSConfig = true
		}
	}
	if !foundOVSConfig {
		t.Fatalf("expected /var/lib/ovs-config -> /opt/ovs-config extraMount")
	}

	cluster, _ := doc["cluster"].(map[string]any)
	if allow, _ := cluster["allowSchedulingOnControlPlanes"].(bool); !allow {
		t.Fatalf("expected allowSchedulingOnControlPlanes == true for all-in-one")
	}
	netMap, _ := cluster["network"].(map[string]any)
	cniMap, _ := netMap["cni"].(map[string]any)
	if cniName, _ := cniMap["name"].(string); cniName != "none" {
		t.Fatalf("cluster.network.cni.name = %q, want none", cniName)
	}

	inlines, _ := cluster["inlineManifests"].([]any)
	totalBytes := 0
	var combined strings.Builder
	for _, item := range inlines {
		m, _ := item.(map[string]any)
		c, _ := m["contents"].(string)
		totalBytes += len(c)
		combined.WriteString(c)
		combined.WriteByte('\n')
	}
	if totalBytes == 0 || totalBytes >= MaxInlineBytes {
		t.Fatalf("inlineManifests size %d out of bounds (0, %d)", totalBytes, MaxInlineBytes)
	}
	body := combined.String()
	for _, want := range []string{
		"ark-system",
		"flux-system",
		"ark-admin-credentials",
		"ark-git-internal-token",
		"ark-webhook-token",
		"ark-bootstrap",
		secrets.AdminPasswordHash,
		secrets.GitAuthToken,
		secrets.WebhookToken,
		secrets.JWTSecret,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("inlineManifests missing %q", want)
		}
	}
}

func TestJoinModeTLSPinning(t *testing.T) {
	sampleYAML := "version: v1alpha1\nmachine:\n  type: worker\ncluster:\n  network:\n    cni:\n      name: none\n"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/cluster/join" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req joinRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Token != "join-tok-123" || req.Hostname != "ark-worker-01" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(joinResponse{MachineConfigYAML: sampleYAML})
	}))
	defer srv.Close()

	cert := srv.Certificate()
	sum := sha256.Sum256(cert.Raw)
	goodFP := "sha256:" + strings.ToUpper(hex.EncodeToString(sum[:]))

	cfg := InstallerConfig{
		Mode:          "join",
		Role:          "worker-only",
		Hostname:      "ark-worker-01",
		Disk:          "/dev/vda",
		JoinURL:       srv.URL,
		JoinToken:     "join-tok-123",
		CAFingerprint: goodFP,
	}
	got, err := FetchJoinMachineConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("FetchJoinMachineConfig with valid fingerprint failed: %v", err)
	}
	if strings.TrimSpace(string(got)) != strings.TrimSpace(sampleYAML) {
		t.Fatalf("unexpected join YAML:\n%s", string(got))
	}

	badCfg := cfg
	badCfg.CAFingerprint = "sha256:" + strings.Repeat("00", 32)
	if _, err := FetchJoinMachineConfig(context.Background(), badCfg); err == nil {
		t.Fatalf("expected FetchJoinMachineConfig with mismatched fingerprint to fail")
	}
}

func TestDryRunDirOutput(t *testing.T) {
	dryDir := t.TempDir()
	secretPass := "DryRunPass#99"
	cfg := InstallerConfig{
		Mode:           "create",
		Role:           "master-only",
		StorageProfile: "lite",
		Disk:           "/dev/nvme0n1",
		Hostname:       "ark-master-01",
		NetworkMode:    "dhcp",
		ClusterName:    "ark-lab",
		AdminPassword:  secretPass,
		DryRunDir:      dryDir,
		NonInteractive: true,
	}

	summary, err := ExecuteInstall(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExecuteInstall: %v", err)
	}
	if summary.Hostname != "ark-master-01" || summary.Mode != "create" {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	userData, err := os.ReadFile(filepath.Join(dryDir, "user-data"))
	if err != nil {
		t.Fatalf("read user-data: %v", err)
	}
	if strings.Contains(string(userData), secretPass) {
		t.Fatalf("user-data contains plaintext admin password")
	}

	metaData, err := os.ReadFile(filepath.Join(dryDir, "meta-data"))
	if err != nil {
		t.Fatalf("read meta-data: %v", err)
	}
	if !strings.Contains(string(metaData), "local-hostname: ark-master-01") {
		t.Fatalf("unexpected meta-data: %s", string(metaData))
	}

	summaryRaw, err := os.ReadFile(filepath.Join(dryDir, "install-summary.json"))
	if err != nil {
		t.Fatalf("read install-summary.json: %v", err)
	}
	if strings.Contains(string(summaryRaw), secretPass) {
		t.Fatalf("install-summary.json contains plaintext admin password")
	}
}

func TestInteractiveWizardScriptedCreate(t *testing.T) {
	input := strings.Join([]string{
		"create",
		"all-in-one",
		"lite",
		"dhcp",
		"ark-tui-01",
		"/dev/vda",
		"ark-tui-cluster",
		"WizardPass123!",
		"y",
		"",
	}, "\n")
	var out bytes.Buffer
	cfg, err := RunInteractiveWizard(strings.NewReader(input), &out, InstallerConfig{DryRunDir: t.TempDir()})
	if err != nil {
		t.Fatalf("RunInteractiveWizard: %v", err)
	}
	if cfg.Mode != "create" || cfg.Hostname != "ark-tui-01" || cfg.Disk != "/dev/vda" || cfg.ClusterName != "ark-tui-cluster" {
		t.Fatalf("unexpected wizard config: %+v", cfg)
	}
	if !strings.Contains(out.String(), InstallerVersion) {
		t.Fatalf("expected TUI banner to contain %s, got:\n%s", InstallerVersion, out.String())
	}
}

func TestMachineConfigSetsKubeletValidSubnets(t *testing.T) {
	secrets, err := GenerateClusterSecrets("SubnetTest#2026")
	if err != nil {
		t.Fatalf("GenerateClusterSecrets: %v", err)
	}

	staticRaw, err := BuildCreateMachineConfig(InstallerConfig{
		Mode:          "create",
		Role:          "all-in-one",
		NetworkMode:   "static",
		IPCIDR:        "192.168.200.72/24",
		Gateway:       "192.168.200.1",
		Disk:          "/dev/sda",
		Hostname:      "ark-lab-01",
		ClusterName:   "ark-cluster",
		AdminPassword: "SubnetTest#2026",
	}, secrets)
	if err != nil {
		t.Fatalf("BuildCreateMachineConfig static: %v", err)
	}
	var staticDoc map[string]any
	if err := yaml.Unmarshal(staticRaw, &staticDoc); err != nil {
		t.Fatalf("unmarshal static yaml: %v", err)
	}
	staticKubelet := staticDoc["machine"].(map[string]any)["kubelet"].(map[string]any)
	staticSubnets := staticKubelet["nodeIP"].(map[string]any)["validSubnets"].([]any)
	wantStatic := []string{"192.168.200.0/24", "!100.64.0.0/16", "!10.244.0.0/16"}
	if len(staticSubnets) != len(wantStatic) {
		t.Fatalf("static validSubnets = %v, want %v", staticSubnets, wantStatic)
	}
	for i, w := range wantStatic {
		if staticSubnets[i] != w {
			t.Fatalf("static validSubnets = %v, want %v", staticSubnets, wantStatic)
		}
	}

	dhcpRaw, err := BuildCreateMachineConfig(InstallerConfig{
		Mode:          "create",
		Role:          "all-in-one",
		NetworkMode:   "dhcp",
		Disk:          "/dev/sda",
		Hostname:      "ark-dhcp-01",
		ClusterName:   "ark-cluster",
		AdminPassword: "SubnetTest#2026",
	}, secrets)
	if err != nil {
		t.Fatalf("BuildCreateMachineConfig dhcp: %v", err)
	}
	var dhcpDoc map[string]any
	if err := yaml.Unmarshal(dhcpRaw, &dhcpDoc); err != nil {
		t.Fatalf("unmarshal dhcp yaml: %v", err)
	}
	dhcpKubelet := dhcpDoc["machine"].(map[string]any)["kubelet"].(map[string]any)
	dhcpSubnets := dhcpKubelet["nodeIP"].(map[string]any)["validSubnets"].([]any)
	wantDHCP := []string{"0.0.0.0/0", "!100.64.0.0/16", "!10.244.0.0/16"}
	if len(dhcpSubnets) != len(wantDHCP) {
		t.Fatalf("dhcp validSubnets = %v, want %v", dhcpSubnets, wantDHCP)
	}
	for i, w := range wantDHCP {
		if dhcpSubnets[i] != w {
			t.Fatalf("dhcp validSubnets = %v, want %v", dhcpSubnets, wantDHCP)
		}
	}
}
