package installer

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const InstallerVersion = "v0.2.1"

func ExecuteInstall(ctx context.Context, cfg InstallerConfig) (InstallSummary, error) {
	cfg = ApplyDefaults(cfg)
	if err := ValidateConfig(cfg); err != nil {
		return InstallSummary{}, err
	}

	var userData []byte
	var err error
	if cfg.Mode == "create" {
		secrets, secErr := GenerateClusterSecrets(cfg.AdminPassword)
		if secErr != nil {
			return InstallSummary{}, secErr
		}
		userData, err = BuildCreateMachineConfig(cfg, secrets)
	} else {
		userData, err = FetchJoinMachineConfig(ctx, cfg)
	}
	if err != nil {
		return InstallSummary{}, err
	}

	fpNormalized, _ := NormalizeFingerprint(cfg.CAFingerprint)
	summary := InstallSummary{
		Mode:           cfg.Mode,
		Role:           cfg.Role,
		StorageProfile: cfg.StorageProfile,
		Disk:           cfg.Disk,
		Hostname:       cfg.Hostname,
		NetworkMode:    cfg.NetworkMode,
		IPCIDR:         cfg.IPCIDR,
		Gateway:        cfg.Gateway,
		DNS:            cfg.DNS,
		ClusterName:    cfg.ClusterName,
		JoinURL:        cfg.JoinURL,
		CAFingerprint:  fpNormalized,
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if err := WriteInstallTarget(cfg, userData, summary); err != nil {
		return InstallSummary{}, err
	}
	return summary, nil
}

func RunInteractiveWizard(r io.Reader, w io.Writer, defaults InstallerConfig) (InstallerConfig, error) {
	cfg := ApplyDefaults(defaults)
	reader := bufio.NewReader(r)

	_, _ = fmt.Fprintln(w, "\033[1;36m============================================================\033[0m")
	_, _ = fmt.Fprintf(w, "\033[1;36m   Ark Cloud OS %s Live Installer (Talos v1.9.5)        \033[0m\n", InstallerVersion)
	_, _ = fmt.Fprintln(w, "\033[1;36m============================================================\033[0m")

	disks, _ := DetectBlockDevices()
	nics, _ := DetectNetworkInterfaces()
	if len(nics) > 0 {
		_, _ = fmt.Fprintln(w, "\033[1;33mDetected Network Interfaces:\033[0m")
		for _, nic := range nics {
			_, _ = fmt.Fprintf(w, "  - %s (%s, %s)\n", nic.Name, nic.MAC, nic.State)
		}
	}
	if len(disks) > 0 {
		_, _ = fmt.Fprintln(w, "\033[1;33mDetected Block Devices:\033[0m")
		for i, d := range disks {
			_, _ = fmt.Fprintf(w, "  [%d] %s  (%.1f GiB, %s)\n", i+1, d.Path, d.SizeGB, d.Model)
		}
		if cfg.Disk == "" {
			cfg.Disk = disks[0].Path
		}
	}

	var err error
	cfg.Mode, err = promptChoice(reader, w, "Install Mode", []string{"create", "join"}, cfg.Mode)
	if err != nil {
		return cfg, err
	}

	if cfg.Mode == "create" {
		cfg.Role, err = promptChoice(reader, w, "Node Role", []string{"all-in-one", "master-only"}, cfg.Role)
	} else {
		if cfg.Role == "all-in-one" && defaults.Role == "" {
			cfg.Role = "worker-only"
		}
		cfg.Role, err = promptChoice(reader, w, "Node Role", []string{"worker-only", "master-only", "all-in-one"}, cfg.Role)
	}
	if err != nil {
		return cfg, err
	}

	cfg.StorageProfile, err = promptChoice(reader, w, "Storage Profile", []string{"lite", "ha"}, cfg.StorageProfile)
	if err != nil {
		return cfg, err
	}

	cfg.NetworkMode, err = promptChoice(reader, w, "Network Mode", []string{"dhcp", "static"}, cfg.NetworkMode)
	if err != nil {
		return cfg, err
	}

	if cfg.NetworkMode == "static" {
		cfg.IPCIDR, err = promptLine(reader, w, "Static IP/CIDR (e.g. 192.168.1.50/24)", cfg.IPCIDR, true)
		if err != nil {
			return cfg, err
		}
		cfg.Gateway, err = promptLine(reader, w, "Default Gateway (e.g. 192.168.1.1)", cfg.Gateway, true)
		if err != nil {
			return cfg, err
		}
		if cfg.DNS == "" {
			cfg.DNS = "1.1.1.1"
		}
		cfg.DNS, err = promptLine(reader, w, "DNS Server", cfg.DNS, false)
		if err != nil {
			return cfg, err
		}
	}

	cfg.Hostname, err = promptLine(reader, w, "Node Hostname", cfg.Hostname, true)
	if err != nil {
		return cfg, err
	}

	cfg.Disk, err = promptDisk(reader, w, disks, cfg.Disk)
	if err != nil {
		return cfg, err
	}

	if cfg.Mode == "create" {
		cfg.ClusterName, err = promptLine(reader, w, "Cluster Name", cfg.ClusterName, true)
		if err != nil {
			return cfg, err
		}
		cfg.AdminPassword, err = promptSecretLine(r, reader, w, "Admin Password", cfg.AdminPassword, true)
		if err != nil {
			return cfg, err
		}
	} else {
		cfg.JoinURL, err = promptLine(reader, w, "Control Plane Join URL (e.g. https://192.168.1.10:30443)", cfg.JoinURL, true)
		if err != nil {
			return cfg, err
		}
		cfg.JoinToken, err = promptLine(reader, w, "Cluster Join Token", cfg.JoinToken, true)
		if err != nil {
			return cfg, err
		}
		cfg.CAFingerprint, err = promptLine(reader, w, "TLS CA SHA-256 Fingerprint (sha256:...)", cfg.CAFingerprint, false)
		if err != nil {
			return cfg, err
		}
	}

	_, _ = fmt.Fprintln(w, "\n\033[1;35m--- Installation Summary ---\033[0m")
	_, _ = fmt.Fprintf(w, "  Mode:            %s\n", cfg.Mode)
	_, _ = fmt.Fprintf(w, "  Role:            %s\n", cfg.Role)
	_, _ = fmt.Fprintf(w, "  Storage Profile: %s\n", cfg.StorageProfile)
	_, _ = fmt.Fprintf(w, "  Network:         %s\n", cfg.NetworkMode)
	if cfg.NetworkMode == "static" {
		_, _ = fmt.Fprintf(w, "  IP/Gateway/DNS:  %s / %s / %s\n", cfg.IPCIDR, cfg.Gateway, cfg.DNS)
	}
	_, _ = fmt.Fprintf(w, "  Hostname:        %s\n", cfg.Hostname)
	_, _ = fmt.Fprintf(w, "  Target Disk:     %s\n", cfg.Disk)
	if cfg.Mode == "create" {
		_, _ = fmt.Fprintf(w, "  Cluster Name:    %s\n", cfg.ClusterName)
	} else {
		_, _ = fmt.Fprintf(w, "  Join URL:        %s\n", cfg.JoinURL)
		if cfg.CAFingerprint != "" {
			_, _ = fmt.Fprintf(w, "  CA Fingerprint:  %s\n", cfg.CAFingerprint)
		}
	}

	confirm, err := promptLine(reader, w, "Proceed and wipe target disk? [y/N]", "n", false)
	if err != nil {
		return cfg, err
	}
	lower := strings.ToLower(strings.TrimSpace(confirm))
	if lower != "y" && lower != "yes" {
		return cfg, errors.New("installation cancelled by user")
	}
	return cfg, nil
}

func promptChoice(reader *bufio.Reader, w io.Writer, label string, options []string, defaultVal string) (string, error) {
	for {
		_, _ = fmt.Fprintf(w, "%s (%s) [%s]: ", label, strings.Join(options, "/"), defaultVal)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		val := strings.TrimSpace(line)
		if val == "" {
			val = defaultVal
		}
		for _, opt := range options {
			if val == opt {
				return val, nil
			}
		}
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("invalid choice %q for %s", val, label)
		}
		_, _ = fmt.Fprintf(w, "Please choose one of: %s\n", strings.Join(options, ", "))
	}
}

func promptLine(reader *bufio.Reader, w io.Writer, label, defaultVal string, required bool) (string, error) {
	for {
		if defaultVal != "" {
			_, _ = fmt.Fprintf(w, "%s [%s]: ", label, defaultVal)
		} else {
			_, _ = fmt.Fprintf(w, "%s: ", label)
		}
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		val := strings.TrimSpace(line)
		if val == "" {
			val = defaultVal
		}
		if val != "" || !required {
			return val, nil
		}
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("%s is required", label)
		}
		_, _ = fmt.Fprintf(w, "%s cannot be empty.\n", label)
	}
}

func promptSecretLine(r io.Reader, reader *bufio.Reader, w io.Writer, label, defaultVal string, required bool) (string, error) {
	if f, ok := r.(*os.File); ok {
		if info, err := f.Stat(); err == nil && (info.Mode()&os.ModeCharDevice) != 0 {
			cmd := exec.Command("stty", "-echo")
			cmd.Stdin = f
			if cmd.Run() == nil {
				defer func() {
					restore := exec.Command("stty", "echo")
					restore.Stdin = f
					_ = restore.Run()
					_, _ = fmt.Fprintln(w)
				}()
			}
		}
	}
	return promptLine(reader, w, label, defaultVal, required)
}

func promptDisk(reader *bufio.Reader, w io.Writer, disks []BlockDevice, defaultDisk string) (string, error) {
	val, err := promptLine(reader, w, "Target Disk (path or index)", defaultDisk, true)
	if err != nil {
		return "", err
	}
	for i, d := range disks {
		if val == fmt.Sprintf("%d", i+1) {
			return d.Path, nil
		}
	}
	return val, nil
}
