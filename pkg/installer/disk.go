package installer

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func DetectBlockDevices() ([]BlockDevice, error) {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil, err
	}
	var out []BlockDevice
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "sr") || strings.HasPrefix(name, "fd") || strings.HasPrefix(name, "dm-") || strings.HasPrefix(name, "zram") {
			continue
		}
		sizeBytes, err := os.ReadFile(filepath.Join("/sys/block", name, "size"))
		if err != nil {
			continue
		}
		sectors, err := strconv.ParseUint(strings.TrimSpace(string(sizeBytes)), 10, 64)
		if err != nil || sectors == 0 {
			continue
		}
		modelRaw, _ := os.ReadFile(filepath.Join("/sys/block", name, "device", "model"))
		model := strings.TrimSpace(string(modelRaw))
		if model == "" {
			model = "Disk"
		}
		out = append(out, BlockDevice{
			Name:   name,
			Path:   "/dev/" + name,
			SizeGB: float64(sectors*512) / (1024 * 1024 * 1024),
			Model:  model,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func DetectNetworkInterfaces() ([]NetworkInterface, error) {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil, err
	}
	var out []NetworkInterface
	for _, entry := range entries {
		name := entry.Name()
		if name == "lo" {
			continue
		}
		macRaw, _ := os.ReadFile(filepath.Join("/sys/class/net", name, "address"))
		stateRaw, _ := os.ReadFile(filepath.Join("/sys/class/net", name, "operstate"))
		out = append(out, NetworkInterface{
			Name:  name,
			MAC:   strings.TrimSpace(string(macRaw)),
			State: strings.TrimSpace(string(stateRaw)),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func BuildMetaDataYAML(hostname string) []byte {
	return []byte(fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", hostname, hostname))
}

func WriteInstallTarget(cfg InstallerConfig, userData []byte, summary InstallSummary) error {
	metaData := BuildMetaDataYAML(cfg.Hostname)
	if cfg.DryRunDir != "" {
		if err := os.MkdirAll(cfg.DryRunDir, 0o755); err != nil {
			return fmt.Errorf("create dry-run dir: %w", err)
		}
		if err := os.WriteFile(filepath.Join(cfg.DryRunDir, "user-data"), userData, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(cfg.DryRunDir, "meta-data"), metaData, 0o644); err != nil {
			return err
		}
		summaryBytes, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		summaryBytes = append(summaryBytes, '\n')
		return os.WriteFile(filepath.Join(cfg.DryRunDir, "install-summary.json"), summaryBytes, 0o644)
	}

	if err := streamImageToDisk(cfg.ImagePath, cfg.Disk); err != nil {
		return err
	}
	if err := runCmd("sgdisk", "--move-second-header", cfg.Disk); err != nil {
		return fmt.Errorf("sgdisk move-second-header: %w", err)
	}
	if err := runCmd("sgdisk", "-n", "0:-16M:0", "-t", "0:0700", "-c", "0:CIDATA", cfg.Disk); err != nil {
		return fmt.Errorf("sgdisk create CIDATA partition: %w", err)
	}
	_ = runCmd("partprobe", cfg.Disk)
	_ = runCmd("partx", "-u", cfg.Disk)
	_ = runCmd("blockdev", "--rereadpt", cfg.Disk)
	_ = runCmd("mdev", "-s")

	partPath, err := findHighestPartition(cfg.Disk)
	if err != nil {
		return err
	}
	if err := runCmd("mkfs.vfat", "-F", "32", "-n", "CIDATA", partPath); err != nil {
		return fmt.Errorf("mkfs.vfat %s: %w", partPath, err)
	}

	mntDir, err := os.MkdirTemp("", "ark-cidata-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(mntDir) }()

	if err := runCmd("mount", "-t", "vfat", partPath, mntDir); err != nil {
		return fmt.Errorf("mount %s: %w", partPath, err)
	}
	mounted := true
	defer func() {
		if mounted {
			_ = runCmd("umount", mntDir)
		}
	}()

	if err := os.WriteFile(filepath.Join(mntDir, "user-data"), userData, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(mntDir, "meta-data"), metaData, 0o644); err != nil {
		return err
	}
	_ = runCmd("sync")
	if err := runCmd("umount", mntDir); err != nil {
		return fmt.Errorf("umount %s: %w", mntDir, err)
	}
	mounted = false
	_ = runCmd("sync")

	if !cfg.NoReboot {
		_ = runCmd("reboot", "-f")
	}
	return nil
}

func streamImageToDisk(imagePath, disk string) error {
	xzCmd := exec.Command("xz", "-dc", imagePath)
	ddCmd := exec.Command("dd", "of="+disk, "bs=4M", "conv=fsync")
	pipe, err := xzCmd.StdoutPipe()
	if err != nil {
		return err
	}
	ddCmd.Stdin = pipe
	var xzErr, ddErr strings.Builder
	xzCmd.Stderr = &xzErr
	ddCmd.Stderr = &ddErr

	if err := xzCmd.Start(); err != nil {
		return fmt.Errorf("start xz: %w", err)
	}
	if err := ddCmd.Start(); err != nil {
		_ = xzCmd.Process.Kill()
		return fmt.Errorf("start dd: %w", err)
	}
	if err := xzCmd.Wait(); err != nil {
		_ = ddCmd.Wait()
		return fmt.Errorf("xz failed: %w: %s", err, xzErr.String())
	}
	if err := ddCmd.Wait(); err != nil {
		return fmt.Errorf("dd failed: %w: %s", err, ddErr.String())
	}
	return nil
}

func findHighestPartition(disk string) (string, error) {
	out, err := exec.Command("sgdisk", "-p", disk).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("sgdisk -p %s: %w: %s", disk, err, string(out))
	}
	re := regexp.MustCompile(`(?m)^\s*(\d+)\s+\d+\s+\d+`)
	matches := re.FindAllStringSubmatch(string(out), -1)
	if len(matches) == 0 {
		return "", fmt.Errorf("no partitions found on %s", disk)
	}
	maxPart := 0
	for _, m := range matches {
		n, err := strconv.Atoi(m[1])
		if err == nil && n > maxPart {
			maxPart = n
		}
	}
	if maxPart == 0 {
		return "", fmt.Errorf("unable to determine CIDATA partition number on %s", disk)
	}
	lastChar := disk[len(disk)-1]
	if lastChar >= '0' && lastChar <= '9' {
		return fmt.Sprintf("%sp%d", disk, maxPart), nil
	}
	return fmt.Sprintf("%s%d", disk, maxPart), nil
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
