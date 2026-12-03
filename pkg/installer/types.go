package installer

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	TalosInstallerImage = "factory.talos.dev/installer/6138299986fa7b8ca368b0463fb1bbf0625ab9a7e24ec29bb4c13c54b95b2bce:v1.9.5"
	MaxInlineBytes      = 100 * 1024
)

type InstallerConfig struct {
	Mode           string
	Role           string
	StorageProfile string
	Disk           string
	Hostname       string
	NetworkMode    string
	IPCIDR         string
	Gateway        string
	DNS            string
	ClusterName    string
	AdminPassword  string
	JoinURL        string
	JoinToken      string
	CAFingerprint  string
	ImagePath      string
	DryRunDir      string
	NonInteractive bool
	NoReboot       bool
}

type ClusterSecrets struct {
	GitAuthToken      string
	WebhookToken      string
	JWTSecret         string
	AdminPasswordHash string
}

type InstallSummary struct {
	Mode           string `json:"mode"`
	Role           string `json:"role"`
	StorageProfile string `json:"storage_profile"`
	Disk           string `json:"disk"`
	Hostname       string `json:"hostname"`
	NetworkMode    string `json:"network_mode"`
	IPCIDR         string `json:"ip_cidr,omitempty"`
	Gateway        string `json:"gateway,omitempty"`
	DNS            string `json:"dns,omitempty"`
	ClusterName    string `json:"cluster_name,omitempty"`
	JoinURL        string `json:"join_url,omitempty"`
	CAFingerprint  string `json:"ca_fingerprint,omitempty"`
	GeneratedAt    string `json:"generated_at"`
}

type BlockDevice struct {
	Name   string
	Path   string
	SizeGB float64
	Model  string
}

type NetworkInterface struct {
	Name  string
	MAC   string
	State string
}

func ApplyDefaults(cfg InstallerConfig) InstallerConfig {
	if cfg.Mode == "" {
		cfg.Mode = "create"
	}
	if cfg.Role == "" {
		if cfg.Mode == "join" {
			cfg.Role = "worker-only"
		} else {
			cfg.Role = "all-in-one"
		}
	}
	if cfg.StorageProfile == "" {
		cfg.StorageProfile = "lite"
	}
	if cfg.NetworkMode == "" {
		cfg.NetworkMode = "dhcp"
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "ark-node-01"
	}
	if cfg.ClusterName == "" {
		cfg.ClusterName = "ark-cluster"
	}
	if cfg.ImagePath == "" {
		cfg.ImagePath = "/mnt/iso/ark/nocloud-amd64.raw.xz"
	}
	return cfg
}

func ValidateConfig(cfg InstallerConfig) error {
	switch cfg.Mode {
	case "create", "join":
	default:
		return fmt.Errorf("invalid mode %q: expected create or join", cfg.Mode)
	}

	switch cfg.Role {
	case "all-in-one", "master-only", "worker-only":
	default:
		return fmt.Errorf("invalid role %q: expected all-in-one, master-only, or worker-only", cfg.Role)
	}

	if cfg.Mode == "create" && cfg.Role == "worker-only" {
		return errors.New("create mode requires all-in-one or master-only role")
	}

	switch cfg.StorageProfile {
	case "lite", "ha":
	default:
		return fmt.Errorf("invalid storage profile %q: expected lite or ha", cfg.StorageProfile)
	}

	switch cfg.NetworkMode {
	case "dhcp", "static":
	default:
		return fmt.Errorf("invalid network mode %q: expected dhcp or static", cfg.NetworkMode)
	}

	if cfg.NetworkMode == "static" {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cfg.IPCIDR)); err != nil {
			return fmt.Errorf("invalid static ip-cidr %q: %w", cfg.IPCIDR, err)
		}
		if net.ParseIP(strings.TrimSpace(cfg.Gateway)) == nil {
			return fmt.Errorf("invalid static gateway %q", cfg.Gateway)
		}
	}

	if strings.TrimSpace(cfg.Hostname) == "" {
		return errors.New("hostname is required")
	}

	if cfg.Mode == "create" && cfg.AdminPassword == "" {
		return errors.New("admin password is required in create mode")
	}

	if cfg.Mode == "join" {
		if strings.TrimSpace(cfg.JoinURL) == "" {
			return errors.New("join-url is required in join mode")
		}
		if strings.TrimSpace(cfg.JoinToken) == "" {
			return errors.New("join-token is required in join mode")
		}
	}

	if cfg.DryRunDir == "" && strings.TrimSpace(cfg.Disk) == "" {
		return errors.New("target disk is required when dry-run-dir is not set")
	}

	return nil
}
