package installer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

func BuildCreateMachineConfig(cfg InstallerConfig, secrets ClusterSecrets) ([]byte, error) {
	cfg = ApplyDefaults(cfg)
	endpoint := resolveControlPlaneEndpoint(cfg)

	doc, err := generateWithTalosctl(cfg.ClusterName, endpoint)
	if err != nil {
		doc, err = generateFallbackTalosConfig(cfg.ClusterName, endpoint)
		if err != nil {
			return nil, err
		}
	}

	if err := patchCreateMachineConfig(doc, cfg, secrets); err != nil {
		return nil, err
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal machine config: %w", err)
	}
	return out, nil
}

func resolveControlPlaneEndpoint(cfg InstallerConfig) string {
	if cfg.NetworkMode == "static" {
		ip, _, err := net.ParseCIDR(strings.TrimSpace(cfg.IPCIDR))
		if err == nil {
			return fmt.Sprintf("https://%s:6443", ip.String())
		}
	}
	return "https://127.0.0.1:6443"
}

func generateWithTalosctl(clusterName, endpoint string) (map[string]any, error) {
	talosctlBin, err := exec.LookPath("talosctl")
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "ark-talos-gen-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	secretsPath := filepath.Join(tmpDir, "secrets.yaml")
	genSecrets := exec.Command(talosctlBin, "gen", "secrets", "-o", secretsPath)
	if out, err := genSecrets.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("talosctl gen secrets: %w: %s", err, string(out))
	}

	genCfg := exec.Command(talosctlBin, "gen", "config", clusterName, endpoint, "--with-secrets", secretsPath, "--output", tmpDir)
	if out, err := genCfg.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("talosctl gen config: %w: %s", err, string(out))
	}

	raw, err := os.ReadFile(filepath.Join(tmpDir, "controlplane.yaml"))
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func generateFallbackTalosConfig(clusterName, endpoint string) (map[string]any, error) {
	machineCA, err := generateSelfSignedCA("talos-machine-ca")
	if err != nil {
		return nil, err
	}
	clusterCA, err := generateSelfSignedCA("kubernetes-ca")
	if err != nil {
		return nil, err
	}
	clusterID, err := randomBase64(32)
	if err != nil {
		return nil, err
	}
	clusterSecret, err := randomBase64(32)
	if err != nil {
		return nil, err
	}
	machineToken, err := randomBase64(32)
	if err != nil {
		return nil, err
	}
	bootstrapToken, err := randomKubeToken()
	if err != nil {
		return nil, err
	}
	aesSecret, err := randomBase64(32)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"version": "v1alpha1",
		"debug":   false,
		"persist": true,
		"machine": map[string]any{
			"type":  "init",
			"token": machineToken,
			"ca":    machineCA,
		},
		"cluster": map[string]any{
			"id":          clusterID,
			"secret":      clusterSecret,
			"clusterName": clusterName,
			"controlPlane": map[string]any{
				"endpoint": endpoint,
			},
			"ca":                        clusterCA,
			"token":                     bootstrapToken,
			"aescbcEncryptionSecret":    aesSecret,
			"secretboxEncryptionSecret": aesSecret,
		},
	}, nil
}

func patchCreateMachineConfig(doc map[string]any, cfg InstallerConfig, secrets ClusterSecrets) error {
	doc["version"] = "v1alpha1"
	doc["debug"] = false
	doc["persist"] = true

	machine := ensureMap(doc, "machine")
	machine["type"] = "init"
	machine["nodeLabels"] = buildNodeLabels(cfg)
	machine["network"] = buildNetworkConfig(cfg)
	machine["install"] = buildInstallConfig(cfg)
	machine["kernel"] = map[string]any{
		"modules": []map[string]any{
			{"name": "openvswitch"},
			{"name": "vfio-pci"},
			{"name": "vhost_net"},
			{"name": "kvm"},
			{"name": "nbd"},
			{"name": "iscsi_tcp"},
			{"name": "configfs"},
		},
	}
	machine["kubelet"] = map[string]any{
		"nodeIP": map[string]any{
			"validSubnets": buildKubeletValidSubnets(cfg),
		},
		"extraMounts": []map[string]any{
			bindMountSrc("/var/lib/openvswitch/etc", "/etc/openvswitch"),
			bindMount("/var/run/openvswitch"),
			bindMount("/var/log/openvswitch"),
			bindMountSrc("/var/lib/ovs-config", "/opt/ovs-config"),
			bindMount("/etc/cni/net.d"),
			bindMount("/var/lib/longhorn"),
			bindMount("/var/mnt"),
		},
	}
	machine["sysctls"] = map[string]any{
		"net.ipv4.ip_forward":          "1",
		"net.ipv6.conf.all.forwarding": "1",
	}
	machine["features"] = map[string]any{
		"rbac":                 true,
		"stableHostname":       true,
		"apidCheckExtKeyUsage": true,
		"diskQuotaSupport":     true,
		"kubePrism": map[string]any{
			"enabled": true,
			"port":    7445,
		},
		"hostDNS": map[string]any{
			"enabled":              true,
			"forwardKubeDNSToHost": true,
		},
		"kubernetesTalosAPIAccess": map[string]any{
			"enabled":                     true,
			"allowedRoles":                []string{"os:admin"},
			"allowedKubernetesNamespaces": []string{"ark-system"},
		},
	}

	cluster := ensureMap(doc, "cluster")
	cluster["clusterName"] = cfg.ClusterName
	cluster["allowSchedulingOnControlPlanes"] = cfg.Role == "all-in-one"
	cluster["network"] = map[string]any{
		"cni": map[string]any{
			"name": "none",
		},
		"podSubnets":     []string{"10.244.0.0/16"},
		"serviceSubnets": []string{"10.96.0.0/12"},
	}
	cluster["extraManifests"] = []string{
		"https://raw.githubusercontent.com/ark-cloud-repo/ark-os-image/main/talos/cni-bootstrap.yaml",
		"https://github.com/fluxcd/flux2/releases/download/v2.5.1/install.yaml",
		"https://raw.githubusercontent.com/ark-cloud-repo/ark-control-plane/main/deploy/k8s/rbac.yaml",
		"https://github.com/kubevirt/kubevirt/releases/download/v1.4.0/kubevirt-operator.yaml",
		"https://github.com/kubevirt/containerized-data-importer/releases/download/v1.61.0/cdi-operator.yaml",
	}

	inlines := buildInlineManifests(secrets)
	totalInline := 0
	for _, m := range inlines {
		if s, ok := m["contents"].(string); ok {
			totalInline += len(s)
		}
	}
	if totalInline >= MaxInlineBytes {
		return fmt.Errorf("inlineManifests size %d exceeds %d byte limit", totalInline, MaxInlineBytes)
	}
	cluster["inlineManifests"] = inlines
	return nil
}

func buildKubeletValidSubnets(cfg InstallerConfig) []string {
	if cfg.NetworkMode == "static" {
		if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(cfg.IPCIDR)); err == nil {
			return []string{ipNet.String(), "!100.64.0.0/16", "!10.244.0.0/16"}
		}
	}
	return []string{"0.0.0.0/0", "!100.64.0.0/16", "!10.244.0.0/16"}
}

func buildNodeLabels(cfg InstallerConfig) map[string]string {
	labels := map[string]string{
		"node-role.cloudos.io/controller": "true",
		"node-role.cloudos.io/network-gw": "true",
		"kube-ovn/role":                   "master",
		"ark.cloudos.io/storage-profile":  cfg.StorageProfile,
	}
	if cfg.Role == "all-in-one" {
		labels["node-role.cloudos.io/compute"] = "true"
		labels["node-role.cloudos.io/storage"] = "true"
	}
	return labels
}

func buildNetworkConfig(cfg InstallerConfig) map[string]any {
	iface := map[string]any{
		"deviceSelector": map[string]any{
			"physical": true,
		},
	}
	netCfg := map[string]any{
		"hostname": cfg.Hostname,
	}
	if cfg.NetworkMode == "static" {
		iface["dhcp"] = false
		iface["addresses"] = []string{strings.TrimSpace(cfg.IPCIDR)}
		iface["routes"] = []map[string]any{
			{
				"network": "0.0.0.0/0",
				"gateway": strings.TrimSpace(cfg.Gateway),
			},
		}
		if dns := strings.TrimSpace(cfg.DNS); dns != "" {
			netCfg["nameservers"] = []string{dns}
		}
	} else {
		iface["dhcp"] = true
	}
	netCfg["interfaces"] = []map[string]any{iface}
	return netCfg
}

func buildInstallConfig(cfg InstallerConfig) map[string]any {
	installCfg := map[string]any{
		"image":      TalosInstallerImage,
		"bootloader": true,
		"wipe":       false,
		"extraKernelArgs": []string{
			"intel_iommu=on",
			"amd_iommu=on",
			"iommu=pt",
			"hugepagesz=1G",
			"module_blacklist=nouveau",
		},
	}
	if cfg.Disk != "" {
		installCfg["disk"] = cfg.Disk
	} else {
		installCfg["diskSelector"] = map[string]any{
			"size": ">= 20GB",
		}
	}
	return installCfg
}

func buildInlineManifests(secrets ClusterSecrets) []map[string]any {
	namespaces := strings.TrimSpace(`
apiVersion: v1
kind: Namespace
metadata:
  name: ark-system
  labels:
    ark.cloudos.io/managed: "true"
---
apiVersion: v1
kind: Namespace
metadata:
  name: flux-system
  labels:
    ark.cloudos.io/managed: "true"
`) + "\n"

	fluxGitSecret := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      "ark-git-internal-token",
			"namespace": "flux-system",
		},
		"type": "Opaque",
		"stringData": map[string]any{
			"username": "ark",
			"password": secrets.GitAuthToken,
		},
	}
	if strings.TrimSpace(secrets.ClusterCAPEM) != "" {
		fluxGitSecret["stringData"].(map[string]any)["ca.crt"] = secrets.ClusterCAPEM
	}

	adminSecret := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      "ark-admin-credentials",
			"namespace": "ark-system",
		},
		"type": "Opaque",
		"stringData": map[string]any{
			"username":      "admin",
			"password-hash": secrets.AdminPasswordHash,
			"jwt-secret":    secrets.JWTSecret,
		},
	}
	arkGitSecret := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      "ark-git-internal-token",
			"namespace": "ark-system",
		},
		"type": "Opaque",
		"stringData": map[string]any{
			"username": "ark",
			"password": secrets.GitAuthToken,
		},
	}
	fluxWebhookSecret := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      "ark-webhook-token",
			"namespace": "flux-system",
		},
		"type": "Opaque",
		"stringData": map[string]any{
			"token": secrets.WebhookToken,
		},
	}
	arkWebhookSecret := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      "ark-webhook-token",
			"namespace": "ark-system",
		},
		"type": "Opaque",
		"stringData": map[string]any{
			"token": secrets.WebhookToken,
		},
	}
	secretDocs := []any{adminSecret, fluxGitSecret, arkGitSecret, fluxWebhookSecret, arkWebhookSecret}
	if strings.TrimSpace(secrets.ControlPlaneCertPEM) != "" && strings.TrimSpace(secrets.ControlPlaneKeyPEM) != "" {
		tlsData := map[string]any{
			"tls.crt": secrets.ControlPlaneCertPEM,
			"tls.key": secrets.ControlPlaneKeyPEM,
			"ca.crt":  secrets.ClusterCAPEM,
		}
		if strings.TrimSpace(secrets.ClusterCAKeyPEM) != "" {
			tlsData["ca.key"] = secrets.ClusterCAKeyPEM
		}
		tlsSecret := map[string]any{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]any{
				"name":      "ark-control-plane-tls",
				"namespace": "ark-system",
			},
			"type":       "Opaque",
			"stringData": tlsData,
		}
		secretDocs = append(secretDocs, tlsSecret)
	}
	var secretBuf bytes.Buffer
	for i, doc := range secretDocs {
		if i > 0 {
			secretBuf.WriteString("---\n")
		}
		b, _ := yaml.Marshal(doc)
		secretBuf.Write(b)
	}
	secretManifests := secretBuf.String()

	bootstrapRoot := strings.TrimSpace(`
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: ark-bootstrap
  namespace: flux-system
spec:
  interval: 24h
  url: https://github.com/ark-cloud-repo/ark-os-image.git
  ref:
    branch: main
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: ark-bootstrap
  namespace: flux-system
spec:
  interval: 24h
  retryInterval: 1m
  prune: true
  path: ./bootstrap
  sourceRef:
    kind: GitRepository
    name: ark-bootstrap
`) + "\n"

	return []map[string]any{
		{
			"name":     "ark-namespaces",
			"contents": namespaces,
		},
		{
			"name":     "ark-cluster-secrets",
			"contents": secretManifests,
		},
		{
			"name":     "ark-bootstrap-root",
			"contents": bootstrapRoot,
		},
	}
}

func bindMount(path string) map[string]any {
	return bindMountSrc(path, path)
}

func bindMountSrc(src, dst string) map[string]any {
	return map[string]any{
		"destination": dst,
		"type":        "bind",
		"source":      src,
		"options":     []string{"bind", "rshared", "rw"},
	}
}

func ensureMap(parent map[string]any, key string) map[string]any {
	if existing, ok := parent[key].(map[string]any); ok && existing != nil {
		return existing
	}
	created := make(map[string]any)
	parent[key] = created
	return created
}

func generateSelfSignedCA(cn string) (map[string]any, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return map[string]any{
		"crt": base64.StdEncoding.EncodeToString(bytes.TrimSpace(certPEM)),
		"key": base64.StdEncoding.EncodeToString(bytes.TrimSpace(keyPEM)),
	}, nil
}

func randomBase64(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func randomKubeToken() (string, error) {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	pick := func(n int) (string, error) {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		out := make([]byte, n)
		for i, v := range b {
			out[i] = chars[int(v)%len(chars)]
		}
		return string(out), nil
	}
	p1, err := pick(6)
	if err != nil {
		return "", err
	}
	p2, err := pick(16)
	if err != nil {
		return "", err
	}
	return p1 + "." + p2, nil
}
