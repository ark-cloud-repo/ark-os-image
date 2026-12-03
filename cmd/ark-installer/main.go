package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/ark-cloud-os/ark-os-image/pkg/installer"
)

func main() {
	var cfg installer.InstallerConfig

	flag.StringVar(&cfg.Mode, "mode", "", "Install mode: create or join")
	flag.StringVar(&cfg.Role, "role", "", "Node role: all-in-one, master-only, or worker-only")
	flag.StringVar(&cfg.StorageProfile, "storage-profile", "", "Storage profile: lite or ha")
	flag.StringVar(&cfg.Disk, "disk", "", "Target block device (e.g. /dev/vda)")
	flag.StringVar(&cfg.Hostname, "hostname", "", "Node hostname")
	flag.StringVar(&cfg.NetworkMode, "network-mode", "", "Network mode: dhcp or static")
	flag.StringVar(&cfg.IPCIDR, "ip-cidr", "", "Static IPv4 CIDR (e.g. 192.168.1.50/24)")
	flag.StringVar(&cfg.Gateway, "gateway", "", "Static default gateway")
	flag.StringVar(&cfg.DNS, "dns", "", "Static DNS server")
	flag.StringVar(&cfg.ClusterName, "cluster-name", "", "Cluster name (create mode)")
	flag.StringVar(&cfg.AdminPassword, "admin-password", "", "Cluster admin password (create mode)")
	flag.StringVar(&cfg.JoinURL, "join-url", "", "Control plane join URL (join mode)")
	flag.StringVar(&cfg.JoinToken, "join-token", "", "Cluster join token (join mode)")
	flag.StringVar(&cfg.CAFingerprint, "ca-fingerprint", "", "TLS CA SHA-256 fingerprint (join mode)")
	flag.StringVar(&cfg.ImagePath, "image-path", "", "Path to Talos nocloud-amd64.raw.xz")
	flag.StringVar(&cfg.DryRunDir, "dry-run-dir", "", "Write user-data, meta-data, and summary to directory instead of disk")
	flag.BoolVar(&cfg.NonInteractive, "non-interactive", false, "Run without interactive TUI prompts")
	flag.BoolVar(&cfg.NoReboot, "no-reboot", false, "Skip automatic reboot after installation")
	flag.Parse()

	if !cfg.NonInteractive {
		var err error
		cfg, err = installer.RunInteractiveWizard(os.Stdin, os.Stdout, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "installer aborted: %v\n", err)
			os.Exit(1)
		}
	}

	summary, err := installer.ExecuteInstall(context.Background(), cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "installation failed: %v\n", err)
		os.Exit(1)
	}

	out, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Printf("Ark installation complete:\n%s\n", string(out))
}
