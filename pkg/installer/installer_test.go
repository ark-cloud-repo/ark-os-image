package installer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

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
	foundMounts := make(map[string]string)
	for _, em := range extraMounts {
		m, _ := em.(map[string]any)
		dst, _ := m["destination"].(string)
		src, _ := m["source"].(string)
		if dst != "" {
			foundMounts[dst] = src
		}
	}
	if foundMounts["/opt/ovs-config"] != "/var/lib/ovs-config" {
		t.Fatalf("expected /var/lib/ovs-config -> /opt/ovs-config extraMount")
	}
	for _, reqPath := range []string{"/var/lib/longhorn", "/var/mnt"} {
		if foundMounts[reqPath] != reqPath {
			t.Fatalf("expected %s extraMount in create config, got %+v", reqPath, foundMounts)
		}
	}
	kernelMap, _ := machine["kernel"].(map[string]any)
	modNames := make(map[string]bool)
	for _, item := range kernelMap["modules"].([]any) {
		if m, ok := item.(map[string]any); ok {
			if name, _ := m["name"].(string); name != "" {
				modNames[name] = true
			}
		}
	}
	for _, reqMod := range []string{"iscsi_tcp", "configfs"} {
		if !modNames[reqMod] {
			t.Fatalf("expected kernel module %s in create config", reqMod)
		}
	}
	featuresMap, _ := machine["features"].(map[string]any)
	talosAPIAccess, _ := featuresMap["kubernetesTalosAPIAccess"].(map[string]any)
	if enabled, _ := talosAPIAccess["enabled"].(bool); !enabled {
		t.Fatalf("expected machine.features.kubernetesTalosAPIAccess.enabled == true")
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
	var joinDoc map[string]any
	if err := yaml.Unmarshal(got, &joinDoc); err != nil {
		t.Fatalf("unmarshal join YAML: %v", err)
	}
	kubeletNodeIP := joinDoc["machine"].(map[string]any)["kubelet"].(map[string]any)["nodeIP"].(map[string]any)
	subnets := kubeletNodeIP["validSubnets"].([]any)
	foundCGNAT := false
	foundPod := false
	for _, s := range subnets {
		if s == "!100.64.0.0/16" {
			foundCGNAT = true
		}
		if s == "!10.244.0.0/16" {
			foundPod = true
		}
	}
	if !foundCGNAT || !foundPod {
		t.Fatalf("expected FetchJoinMachineConfig to patch validSubnets with exclusions, got %v", subnets)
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

func openPTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	unlock := int32(0)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(0x40045431), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = master.Close()
		t.Fatalf("ioctl TIOCSPTLCK: %v", errno)
	}
	var ptyno uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(0x80045430), uintptr(unsafe.Pointer(&ptyno))); errno != 0 {
		_ = master.Close()
		t.Fatalf("ioctl TIOCGPTN: %v", errno)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyno)
	slave, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = master.Close()
		t.Fatalf("open %s: %v", slavePath, err)
	}
	t.Cleanup(func() {
		_ = slave.Close()
		_ = master.Close()
	})
	return master, slave
}

func TestPromptSecretLineRealPTYNoEchoAndRestores(t *testing.T) {
	master, slave := openPTY(t)

	initialStateRaw, err := runSttyFunc(slave, "-g")
	if err != nil {
		t.Fatalf("stty -g before: %v", err)
	}
	initialState := strings.TrimSpace(string(initialStateRaw))

	secretInput := "MyUltraSecret99!"
	var promptOut bytes.Buffer
	mw := io.MultiWriter(slave, &promptOut)
	reader := bufio.NewReader(slave)
	errCh := make(chan error, 1)
	gotCh := make(chan string, 1)
	go func() {
		val, pErr := promptSecretLine(slave, reader, mw, "Admin Password", "", true)
		errCh <- pErr
		gotCh <- val
	}()

	masterFD := int(master.Fd())
	if err := syscall.SetNonblock(masterFD, true); err != nil {
		_ = slave.Close()
		_ = master.Close()
		t.Fatalf("set nonblock on pty master: %v", err)
	}
	readMasterChunk := func() []byte {
		buf := make([]byte, 256)
		n, rErr := syscall.Read(masterFD, buf)
		if n > 0 {
			return buf[:n]
		}
		if rErr != nil && !errors.Is(rErr, syscall.EAGAIN) && !errors.Is(rErr, syscall.EWOULDBLOCK) && !errors.Is(rErr, syscall.EIO) {
			t.Fatalf("read pty master: %v", rErr)
		}
		return nil
	}

	var echoed bytes.Buffer
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(echoed.String(), "Admin Password:") && time.Now().Before(deadline) {
		if chunk := readMasterChunk(); len(chunk) > 0 {
			echoed.Write(chunk)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, wErr := syscall.Write(masterFD, []byte(secretInput+"\n")); wErr != nil {
		t.Fatalf("write pty master: %v", wErr)
	}
	if pErr := <-errCh; pErr != nil {
		t.Fatalf("promptSecretLine failed: %v", pErr)
	}
	got := <-gotCh
	if got != secretInput {
		t.Fatalf("promptSecretLine = %q, want %q", got, secretInput)
	}

	drainDeadline := time.Now().Add(120 * time.Millisecond)
	for time.Now().Before(drainDeadline) {
		if chunk := readMasterChunk(); len(chunk) > 0 {
			echoed.Write(chunk)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}

	if strings.Contains(echoed.String(), secretInput) {
		t.Fatalf("PTY echoed plaintext password: %q", echoed.String())
	}
	if strings.Contains(promptOut.String(), secretInput) {
		t.Fatalf("prompt writer contained password: %q", promptOut.String())
	}

	afterStateRaw, err := runSttyFunc(slave, "-g")
	if err != nil {
		t.Fatalf("stty -g after: %v", err)
	}
	if gotState := strings.TrimSpace(string(afterStateRaw)); gotState != initialState {
		t.Fatalf("terminal state not restored: got %q, want %q", gotState, initialState)
	}
}

func TestPromptSecretLineHidesDefaultValue(t *testing.T) {
	defaultSecret := "PreseededDefault#42"
	var out bytes.Buffer
	got, err := promptSecretLine(strings.NewReader("\n"), bufio.NewReader(strings.NewReader("\n")), &out, "Admin Password", defaultSecret, true)
	if err != nil {
		t.Fatalf("promptSecretLine default: %v", err)
	}
	if got != defaultSecret {
		t.Fatalf("got %q, want %q", got, defaultSecret)
	}
	if strings.Contains(out.String(), defaultSecret) {
		t.Fatalf("prompt output leaked default secret: %q", out.String())
	}
	if !strings.Contains(out.String(), "[configured]") {
		t.Fatalf("expected [configured] marker, got %q", out.String())
	}
}

func TestPromptSecretLineFailsClosedWhenSttyFailsOnTTY(t *testing.T) {
	master, slave := openPTY(t)
	orig := runSttyFunc
	t.Cleanup(func() { runSttyFunc = orig })

	calls := 0
	runSttyFunc = func(f *os.File, args ...string) ([]byte, error) {
		calls++
		if len(args) > 0 && args[0] == "-echo" {
			return []byte("stty: -echo failed"), errors.New("exit status 1")
		}
		return orig(f, args...)
	}

	_, _ = io.WriteString(master, "ShouldNotBeRead!\n")
	var out bytes.Buffer
	got, err := promptSecretLine(slave, bufio.NewReader(slave), &out, "Admin Password", "", true)
	if err == nil {
		t.Fatalf("expected error when stty -echo fails on TTY, got value %q", got)
	}
	if got != "" {
		t.Fatalf("expected empty password when fail-closed, got %q", got)
	}
}

func TestClusterSecretsCAAndInlineManifests(t *testing.T) {
	secrets, err := GenerateClusterSecrets("TlsSecret#2026!", "192.168.200.72")
	if err != nil {
		t.Fatalf("GenerateClusterSecrets: %v", err)
	}
	caBlock, _ := pem.Decode([]byte(secrets.ClusterCAPEM))
	if caBlock == nil {
		t.Fatal("failed to decode ClusterCAPEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caKeyBlock, _ := pem.Decode([]byte(secrets.ClusterCAKeyPEM))
	if caKeyBlock == nil {
		t.Fatal("failed to decode ClusterCAKeyPEM")
	}
	if _, err := x509.ParseECPrivateKey(caKeyBlock.Bytes); err != nil {
		t.Fatalf("parse CA private key: %v", err)
	}
	leafBlock, _ := pem.Decode([]byte(secrets.ControlPlaneCertPEM))
	if leafBlock == nil {
		t.Fatal("failed to decode ControlPlaneCertPEM")
	}
	leafCert, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	for _, host := range []string{"ark-control-plane.ark-system.svc.cluster.local", "192.168.200.72"} {
		if _, err := leafCert.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); err != nil {
			t.Fatalf("leaf cert failed verification for %s: %v", host, err)
		}
	}

	raw, err := BuildCreateMachineConfig(InstallerConfig{
		Mode:          "create",
		Role:          "all-in-one",
		NetworkMode:   "static",
		IPCIDR:        "192.168.200.72/24",
		Gateway:       "192.168.200.1",
		Disk:          "/dev/sda",
		Hostname:      "ark-ca-01",
		ClusterName:   "ark-cluster",
		AdminPassword: "TlsSecret#2026!",
	}, secrets)
	if err != nil {
		t.Fatalf("BuildCreateMachineConfig: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	inlines := doc["cluster"].(map[string]any)["inlineManifests"].([]any)
	total := 0
	foundGitCA := false
	foundTLSSecret := false
	for _, item := range inlines {
		m := item.(map[string]any)
		content := m["contents"].(string)
		total += len(content)
		dec := yaml.NewDecoder(strings.NewReader(content))
		for {
			var sec map[string]any
			dErr := dec.Decode(&sec)
			if errors.Is(dErr, io.EOF) {
				break
			}
			if dErr != nil {
				t.Fatalf("invalid YAML in inlineManifest %s: %v", m["name"], dErr)
			}
			meta, _ := sec["metadata"].(map[string]any)
			sd, _ := sec["stringData"].(map[string]any)
			if sec["kind"] == "Secret" && meta["name"] == "ark-git-internal-token" && meta["namespace"] == "flux-system" {
				if caStr, _ := sd["ca.crt"].(string); strings.Contains(caStr, "BEGIN CERTIFICATE") {
					foundGitCA = true
				}
				if _, hasCAKey := sd["ca.key"]; hasCAKey {
					t.Fatal("flux-system/ark-git-internal-token must not contain ca.key")
				}
				if _, hasTLSKey := sd["tls.key"]; hasTLSKey {
					t.Fatal("flux-system/ark-git-internal-token must not contain tls.key")
				}
			}
			if sec["kind"] == "Secret" && meta["name"] == "ark-control-plane-tls" && meta["namespace"] == "ark-system" {
				if crt, _ := sd["tls.crt"].(string); strings.Contains(crt, "BEGIN CERTIFICATE") {
					if key, _ := sd["tls.key"].(string); strings.Contains(key, "BEGIN EC PRIVATE KEY") {
						if caKeyStr, _ := sd["ca.key"].(string); strings.Contains(caKeyStr, "BEGIN EC PRIVATE KEY") {
							foundTLSSecret = true
						}
					}
				}
			}
		}
	}
	if !foundGitCA {
		t.Fatal("flux-system/ark-git-internal-token missing ca.crt")
	}
	if !foundTLSSecret {
		t.Fatal("ark-system/ark-control-plane-tls missing tls.crt/tls.key")
	}
	if total >= MaxInlineBytes {
		t.Fatalf("inlineManifests budget exceeded: %d >= %d", total, MaxInlineBytes)
	}
}

func TestValidateConfigRejectsReservedCIDRs(t *testing.T) {
	base := InstallerConfig{
		Mode:           "create",
		Role:           "all-in-one",
		StorageProfile: "lite",
		Disk:           "/dev/sda",
		Hostname:       "ark-bad-ip",
		NetworkMode:    "static",
		Gateway:        "192.168.1.1",
		ClusterName:    "ark-cluster",
		AdminPassword:  "ValidPass#1",
	}
	for _, bad := range []string{"100.64.0.5/24", "10.244.1.2/24", "10.96.0.10/24"} {
		cfg := base
		cfg.IPCIDR = bad
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected reserved CIDR IP %s to be rejected", bad)
		}
	}
	okCfg := base
	okCfg.IPCIDR = "192.168.1.50/24"
	if err := ValidateConfig(okCfg); err != nil {
		t.Fatalf("expected valid LAN CIDR to pass, got %v", err)
	}
}

func TestFetchJoinMachineConfigPatchesValidSubnets(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(joinResponse{
			MachineConfigYAML: "version: v1alpha1\nmachine:\n  type: worker\n  kubelet:\n    extraMounts: []\n",
		})
	}))
	defer srv.Close()

	cert := srv.Certificate()
	sum := sha256.Sum256(cert.Raw)
	fp := "sha256:" + hex.EncodeToString(sum[:])

	out, err := FetchJoinMachineConfig(context.Background(), InstallerConfig{
		Mode:          "join",
		Role:          "worker-only",
		Hostname:      "ark-worker-02",
		NetworkMode:   "static",
		IPCIDR:        "192.168.200.73/24",
		Gateway:       "192.168.200.1",
		Disk:          "/dev/sda",
		JoinURL:       srv.URL,
		JoinToken:     "tok-abc",
		CAFingerprint: fp,
	})
	if err != nil {
		t.Fatalf("FetchJoinMachineConfig: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal patched join yaml: %v", err)
	}
	subnets := doc["machine"].(map[string]any)["kubelet"].(map[string]any)["nodeIP"].(map[string]any)["validSubnets"].([]any)
	if len(subnets) != 3 || subnets[0] != "192.168.200.0/24" || subnets[1] != "!100.64.0.0/16" || subnets[2] != "!10.244.0.0/16" {
		t.Fatalf("unexpected patched validSubnets: %v", subnets)
	}
}

func TestPromptSecretLineSignalSubprocessHelper(t *testing.T) {
	if os.Getenv("ARK_TEST_PTY_SIGNAL_HELPER") != "1" {
		return
	}
	_, err := promptSecretLine(os.Stdin, bufio.NewReader(os.Stdin), os.Stdout, "Admin Password", "", true)
	if errors.Is(err, ErrPromptInterrupted) {
		os.Exit(42)
	}
	if err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestPromptSecretLineCancelsAndRestoresTTYOnSIGINTAndSIGTERM(t *testing.T) {
	cases := []struct {
		name    string
		trigger func(masterFD, pid int) error
	}{
		{
			name: "SIGINT",
			trigger: func(masterFD, _ int) error {
				_, err := syscall.Write(masterFD, []byte{0x03})
				return err
			},
		},
		{
			name: "SIGTERM",
			trigger: func(_, pid int) error {
				return syscall.Kill(pid, syscall.SIGTERM)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			master, slave := openPTY(t)
			initialStateRaw, err := runSttyFunc(slave, "-g")
			if err != nil {
				t.Fatalf("stty -g before: %v", err)
			}
			initialState := strings.TrimSpace(string(initialStateRaw))

			cmd := exec.Command(os.Args[0], "-test.run=^TestPromptSecretLineSignalSubprocessHelper$")
			cmd.Env = append(os.Environ(), "ARK_TEST_PTY_SIGNAL_HELPER=1")
			cmd.Stdin = slave
			cmd.Stdout = slave
			cmd.Stderr = slave
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Setsid:  true,
				Setctty: true,
				Ctty:    0,
			}
			if err := cmd.Start(); err != nil {
				t.Fatalf("start signal helper: %v", err)
			}

			masterFD := int(master.Fd())
			if err := syscall.SetNonblock(masterFD, true); err != nil {
				_ = cmd.Process.Kill()
				t.Fatalf("SetNonblock: %v", err)
			}

			var outBuf bytes.Buffer
			deadline := time.Now().Add(3 * time.Second)
			for !strings.Contains(outBuf.String(), "Admin Password:") && time.Now().Before(deadline) {
				buf := make([]byte, 256)
				n, _ := syscall.Read(masterFD, buf)
				if n > 0 {
					outBuf.Write(buf[:n])
					continue
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !strings.Contains(outBuf.String(), "Admin Password:") {
				_ = cmd.Process.Kill()
				t.Fatalf("timed out waiting for password prompt, output=%q", outBuf.String())
			}

			time.Sleep(30 * time.Millisecond)
			if err := tc.trigger(masterFD, cmd.Process.Pid); err != nil {
				_ = cmd.Process.Kill()
				t.Fatalf("trigger %s: %v", tc.name, err)
			}

			waitCh := make(chan error, 1)
			go func() {
				waitCh <- cmd.Wait()
			}()

			select {
			case waitErr := <-waitCh:
				var exitErr *exec.ExitError
				if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != 42 {
					t.Fatalf("expected child exit code 42 on %s, got err=%v", tc.name, waitErr)
				}
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("prompt hung after %s instead of cancelling immediately", tc.name)
			}

			afterStateRaw, err := runSttyFunc(slave, "-g")
			if err != nil {
				t.Fatalf("stty -g after: %v", err)
			}
			if gotState := strings.TrimSpace(string(afterStateRaw)); gotState != initialState {
				t.Fatalf("TTY state not restored after %s: got %q, want %q", tc.name, gotState, initialState)
			}
		})
	}
}

func TestFetchJoinMachineConfigPreservesExistingValidSubnets(t *testing.T) {
	cases := []struct {
		name     string
		existing []string
		want     []string
	}{
		{
			name:     "keeps physical allow and custom exclude adding missing pod exclude",
			existing: []string{"192.168.200.0/24", "!100.64.0.0/16", "!172.16.0.0/12"},
			want:     []string{"192.168.200.0/24", "!100.64.0.0/16", "!172.16.0.0/12", "!10.244.0.0/16"},
		},
		{
			name:     "keeps custom subnet adding both missing exclusions",
			existing: []string{"10.50.0.0/16"},
			want:     []string{"10.50.0.0/16", "!100.64.0.0/16", "!10.244.0.0/16"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]any{
				"version": "v1alpha1",
				"machine": map[string]any{
					"type": "worker",
					"kubelet": map[string]any{
						"nodeIP": map[string]any{
							"validSubnets": tc.existing,
						},
					},
				},
			}
			rawYAML, err := yaml.Marshal(doc)
			if err != nil {
				t.Fatalf("marshal fixture: %v", err)
			}

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(joinResponse{MachineConfigYAML: string(rawYAML)})
			}))
			defer srv.Close()

			cert := srv.Certificate()
			sum := sha256.Sum256(cert.Raw)
			fp := "sha256:" + hex.EncodeToString(sum[:])

			out, err := FetchJoinMachineConfig(context.Background(), InstallerConfig{
				Mode:          "join",
				Role:          "worker-only",
				Hostname:      "ark-worker-03",
				NetworkMode:   "dhcp",
				Disk:          "/dev/sda",
				JoinURL:       srv.URL,
				JoinToken:     "tok-keep",
				CAFingerprint: fp,
			})
			if err != nil {
				t.Fatalf("FetchJoinMachineConfig: %v", err)
			}

			var parsed map[string]any
			if err := yaml.Unmarshal(out, &parsed); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			gotRaw := parsed["machine"].(map[string]any)["kubelet"].(map[string]any)["nodeIP"].(map[string]any)["validSubnets"].([]any)
			if len(gotRaw) != len(tc.want) {
				t.Fatalf("validSubnets = %v, want %v", gotRaw, tc.want)
			}
			for i, w := range tc.want {
				if gotRaw[i] != w {
					t.Fatalf("validSubnets[%d] = %v, want %v (full=%v)", i, gotRaw[i], w, gotRaw)
				}
			}
		})
	}
}

func TestLiveISOInitNoDuplicateBannerAndBuildInjectsVersion(t *testing.T) {
	initRaw, err := os.ReadFile(filepath.Join("..", "..", "installer-iso", "init.sh"))
	if err != nil {
		t.Fatalf("read init.sh: %v", err)
	}
	if strings.Contains(string(initRaw), "Live Installer") {
		t.Fatalf("installer-iso/init.sh must not print a duplicate Live Installer banner")
	}

	buildRaw, err := os.ReadFile(filepath.Join("..", "..", "installer-iso", "build-ark-iso.sh"))
	if err != nil {
		t.Fatalf("read build-ark-iso.sh: %v", err)
	}
	wantLdflag := "github.com/ark-cloud-os/ark-os-image/pkg/installer.InstallerVersion=${RELEASE_VERSION}"
	if !strings.Contains(string(buildRaw), wantLdflag) {
		t.Fatalf("build-ark-iso.sh missing ldflag injection for %s", wantLdflag)
	}
}

func TestJoinModeAppendsStorageModulesAndMountsWithoutTalosAPIAccess(t *testing.T) {
	sampleYAML := "version: v1alpha1\nmachine:\n  type: worker\n  kernel:\n    modules:\n      - name: openvswitch\n  kubelet:\n    extraMounts:\n      - destination: /etc/cni/net.d\n        type: bind\n        source: /etc/cni/net.d\n"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(joinResponse{MachineConfigYAML: sampleYAML})
	}))
	defer srv.Close()

	sum := sha256.Sum256(srv.Certificate().Raw)
	out, err := FetchJoinMachineConfig(context.Background(), InstallerConfig{
		Mode:          "join",
		Role:          "worker-only",
		Hostname:      "ark-worker-04",
		NetworkMode:   "dhcp",
		Disk:          "/dev/sda",
		JoinURL:       srv.URL,
		JoinToken:     "tok-storage",
		CAFingerprint: "sha256:" + hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatalf("FetchJoinMachineConfig: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	machine := doc["machine"].(map[string]any)
	mods := make(map[string]bool)
	for _, item := range machine["kernel"].(map[string]any)["modules"].([]any) {
		if m, ok := item.(map[string]any); ok {
			if n, _ := m["name"].(string); n != "" {
				mods[n] = true
			}
		}
	}
	for _, req := range []string{"openvswitch", "iscsi_tcp", "configfs"} {
		if !mods[req] {
			t.Fatalf("join config missing module %s", req)
		}
	}
	mounts := make(map[string]string)
	for _, item := range machine["kubelet"].(map[string]any)["extraMounts"].([]any) {
		if m, ok := item.(map[string]any); ok {
			if dst, _ := m["destination"].(string); dst != "" {
				mounts[dst], _ = m["source"].(string)
			}
		}
	}
	for _, req := range []string{"/etc/cni/net.d", "/var/lib/longhorn", "/var/mnt"} {
		if mounts[req] != req {
			t.Fatalf("join config missing mount %s, got %+v", req, mounts)
		}
	}
	if features, ok := machine["features"].(map[string]any); ok {
		if _, hasTalosAPI := features["kubernetesTalosAPIAccess"]; hasTalosAPI {
			t.Fatalf("worker join config must never enable kubernetesTalosAPIAccess")
		}
	}
}
