# ark-os-image

Immutable Talos Linux v1.9.5 OS image profiles, Proxmox-style Live TUI Installer ISO (`cmd/ark-installer`), universal hardware-agnostic MachineConfig templates, Sylva-style strict dependency Bootstrap DAG, clean `state-template` GitOps seed tree, and formal `everystate conform` verification for Ark Private Cloud OS.

## Zero-`talosctl` Live Installer Quickstart (`v0.2.1`)

1. **Download & Boot ISO** from [Releases (`v0.2.1`)](https://github.com/ark-cloud-repo/ark-os-image/releases/tag/v0.2.1) (`ark-v0.2.1-installer-amd64.iso`) on bare-metal or KVM/Proxmox VMs.
2. **Interactive TUI Setup (no external CLI needed):**
   - Choose **`create`** (initial cluster) or **`join`** (add nodes 1-by-1 with a single-use SHA-256 CA-pinned Join Token from the Web Console).
   - Select node role (**`all-in-one`**, **`master-only`**, or **`worker-only`**), storage profile (**`lite`** `local-path` default or **`ha`** Longhorn), network (`dhcp` or `static`), target disk (`diskSelector >= 20GB`), and **Admin Password** (hashed with PBKDF2-SHA256).
   - The installer flashes Talos Linux, generates unique 256-bit cluster secrets, writes `CIDATA` (`user-data` / `meta-data`), and reboots into a clean empty cluster (`state-template` has zero dummy tenants/workloads).
3. **Open HTTPS Web Console:**
   Once Flux Stage 0–3 complete automatically, access **`https://<NODE_IP>:30443`** and log in with your Admin Password.

## Adding Nodes 1-by-1 (Proxmox-style Clustering)

1. In the Ark Web Console (`Nodes` view), click **`[+ Add Node]`**, pick **`Worker Only`**, **`Master Only`**, or **`All-in-One`**, and generate a 15-minute single-use join token (`arkjoin_...`) with pinned control-plane HTTPS URL and SHA-256 CA fingerprint.
2. Boot the next machine from **`ark-v0.2.1-installer-amd64.iso`**, choose **`join`**, enter the Control Plane URL, CA SHA-256 fingerprint, and token — the node fetches its MachineConfig over TLS and joins automatically.

## Ultra-Lite Footprint & Structure

- `installer-iso/` & `cmd/ark-installer/` — Pure-Go TUI installer + Alpine v3.21 GRUB BIOS/UEFI hybrid ISO builder (`~182 MiB` ISO with embedded `nocloud-amd64.raw.xz`).
- `talos/` — Hardware-agnostic `controlplane.yaml`, `worker.yaml`, and `all-in-one.yaml` (`diskSelector`, `cni: none`, writable `/var/lib/openvswitch/*` `extraMounts`, Flux + RBAC `extraManifests`, `useEmulation: true` KubeVirt support).
- `bootstrap/` — Strict 4-stage Flux Bootstrap DAG (`stage-0-cni` -> `stage-1-csi-git` -> `stage-2-kubevirt` -> `stage-3-ark-core`) tuned for minimal footprint (`24Mi`/`64Mi` requests, `local-path` default CSI).
- `state-template/` — Blank GitOps seed tree (`core/system-release.yaml`, `adapters/local-path.yaml`, `plugins/registry.yaml`, empty `tenants/`).
- `pkg/dagverify/` & `cmd/dagverify/` — YAML, universal Talos template, Bootstrap DAG invariants, and `everystate conform` verification against `BootstrapDAG.tla`.

## Verify

```sh
go test -count=1 -v ./...
go run ./cmd/dagverify
```
