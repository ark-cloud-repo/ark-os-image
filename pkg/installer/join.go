package installer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type joinRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	Role     string `json:"role"`
	IPCIDR   string `json:"ip_cidr,omitempty"`
	Gateway  string `json:"gateway,omitempty"`
	DNS      string `json:"dns,omitempty"`
	Disk     string `json:"disk,omitempty"`
}

type joinResponse struct {
	MachineConfigYAML string `json:"machine_config_yaml"`
}

func NormalizeFingerprint(fp string) (string, error) {
	cleaned := strings.ToLower(strings.TrimSpace(fp))
	cleaned = strings.TrimPrefix(cleaned, "sha256:")
	if cleaned == "" {
		return "", nil
	}
	if len(cleaned) != 64 {
		return "", fmt.Errorf("invalid sha256 fingerprint length %d: want 64 hex chars", len(cleaned))
	}
	if _, err := hex.DecodeString(cleaned); err != nil {
		return "", fmt.Errorf("invalid sha256 fingerprint hex: %w", err)
	}
	return cleaned, nil
}

func NewPinnedHTTPClient(caFingerprint string) (*http.Client, error) {
	expectedFP, err := NormalizeFingerprint(caFingerprint)
	if err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if expectedFP != "" {
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no TLS certificates")
			}
			leafSum := sha256.Sum256(rawCerts[0])
			if hex.EncodeToString(leafSum[:]) == expectedFP {
				return nil
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse leaf certificate: %w", err)
			}
			for _, raw := range rawCerts[1:] {
				sum := sha256.Sum256(raw)
				if hex.EncodeToString(sum[:]) != expectedFP {
					continue
				}
				caCert, err := x509.ParseCertificate(raw)
				if err != nil {
					continue
				}
				roots := x509.NewCertPool()
				roots.AddCert(caCert)
				intermediates := x509.NewCertPool()
				for _, mid := range rawCerts[1:] {
					if c, err := x509.ParseCertificate(mid); err == nil {
						intermediates.AddCert(c)
					}
				}
				if _, err := leaf.Verify(x509.VerifyOptions{
					Roots:         roots,
					Intermediates: intermediates,
				}); err == nil {
					return nil
				}
			}
			return fmt.Errorf("tls certificate fingerprint mismatch: got sha256:%s, want sha256:%s", hex.EncodeToString(leafSum[:]), expectedFP)
		}
	}

	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}

func FetchJoinMachineConfig(ctx context.Context, cfg InstallerConfig) ([]byte, error) {
	client, err := NewPinnedHTTPClient(cfg.CAFingerprint)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(strings.TrimSpace(cfg.JoinURL), "/") + "/api/v1/cluster/join"
	payload := joinRequest{
		Token:    cfg.JoinToken,
		Hostname: cfg.Hostname,
		Role:     cfg.Role,
		IPCIDR:   cfg.IPCIDR,
		Gateway:  cfg.Gateway,
		DNS:      cfg.DNS,
		Disk:     cfg.Disk,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read join response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("join endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed joinResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("decode join JSON response: %w", err)
	}
	if strings.TrimSpace(parsed.MachineConfigYAML) == "" {
		return nil, errors.New("join response contained empty machine_config_yaml")
	}

	var doc map[string]any
	if err := yaml.Unmarshal([]byte(parsed.MachineConfigYAML), &doc); err != nil {
		return nil, fmt.Errorf("invalid machine_config_yaml from join endpoint: %w", err)
	}
	if len(doc) == 0 {
		return nil, errors.New("join response machine_config_yaml parsed to empty document")
	}

	ensureJoinKubeletValidSubnets(doc, cfg)
	ensureJoinStorageHostConfig(doc)
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal join machine_config_yaml: %w", err)
	}
	return out, nil
}

func ensureJoinStorageHostConfig(doc map[string]any) {
	machine := ensureMap(doc, "machine")
	kernel := ensureMap(machine, "kernel")
	var mods []any
	seenMod := make(map[string]bool)
	switch existing := kernel["modules"].(type) {
	case []any:
		for _, item := range existing {
			if m, ok := item.(map[string]any); ok {
				if name, _ := m["name"].(string); strings.TrimSpace(name) != "" {
					seenMod[name] = true
				}
			}
			mods = append(mods, item)
		}
	case []map[string]any:
		for _, m := range existing {
			if name, _ := m["name"].(string); strings.TrimSpace(name) != "" {
				seenMod[name] = true
			}
			mods = append(mods, m)
		}
	}
	for _, reqMod := range []string{"iscsi_tcp", "configfs"} {
		if !seenMod[reqMod] {
			mods = append(mods, map[string]any{"name": reqMod})
			seenMod[reqMod] = true
		}
	}
	kernel["modules"] = mods

	kubelet := ensureMap(machine, "kubelet")
	var mounts []any
	seenMount := make(map[string]bool)
	switch existing := kubelet["extraMounts"].(type) {
	case []any:
		for _, item := range existing {
			if m, ok := item.(map[string]any); ok {
				if dst, _ := m["destination"].(string); strings.TrimSpace(dst) != "" {
					seenMount[dst] = true
				}
			}
			mounts = append(mounts, item)
		}
	case []map[string]any:
		for _, m := range existing {
			if dst, _ := m["destination"].(string); strings.TrimSpace(dst) != "" {
				seenMount[dst] = true
			}
			mounts = append(mounts, m)
		}
	}
	for _, reqMount := range []string{"/var/lib/longhorn", "/var/mnt"} {
		if !seenMount[reqMount] {
			mounts = append(mounts, bindMount(reqMount))
			seenMount[reqMount] = true
		}
	}
	kubelet["extraMounts"] = mounts
}

func ensureJoinKubeletValidSubnets(doc map[string]any, cfg InstallerConfig) {
	machine := ensureMap(doc, "machine")
	kubelet := ensureMap(machine, "kubelet")
	nodeIP := ensureMap(kubelet, "nodeIP")

	var preserved []string
	seen := make(map[string]bool)
	appendUnique := func(raw string) {
		val := strings.TrimSpace(raw)
		if val == "" || seen[val] {
			return
		}
		seen[val] = true
		preserved = append(preserved, val)
	}

	switch existing := nodeIP["validSubnets"].(type) {
	case []any:
		for _, item := range existing {
			if s, ok := item.(string); ok {
				appendUnique(s)
			}
		}
	case []string:
		for _, s := range existing {
			appendUnique(s)
		}
	}

	if len(preserved) == 0 {
		nodeIP["validSubnets"] = buildKubeletValidSubnets(cfg)
		return
	}

	appendUnique("!100.64.0.0/16")
	appendUnique("!10.244.0.0/16")
	nodeIP["validSubnets"] = preserved
}
