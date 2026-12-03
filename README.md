# ark-os-image

Immutable Talos Linux v1.9.5 OS image profiles, universal hardware-agnostic MachineConfig templates, Sylva-style strict dependency Bootstrap DAG, initial `state-template` GitOps seed tree, and formal `everystate conform` verification for Ark Private Cloud OS.

## Universal Zero-Touch Quickstart (Any Bare-Metal / VM)

1. **Download ISO or QCOW2** from [Releases](https://github.com/ark-cloud-repo/ark-os-image/releases) and boot your host (configure static IP via `F3` on Talos console if not using DHCP).
2. **Generate config & apply with remote universal patch** (`diskSelector` automatically matches any disk >= 20GB — SATA, NVMe, VirtIO, or SCSI):

```bash
talosctl gen config ark-cluster https://<NODE_IP>:6443 \
  --config-patch-control-plane @<(curl -sL https://raw.githubusercontent.com/ark-cloud-repo/ark-os-image/main/talos/all-in-one.yaml) \
  -o _out/talos

talosctl apply-config --insecure --nodes <NODE_IP> --file _out/talos/controlplane.yaml
talosctl bootstrap --nodes <NODE_IP> --endpoints <NODE_IP>
talosctl kubeconfig --nodes <NODE_IP> --endpoints <NODE_IP>
```

Multi-node clusters replace `all-in-one.yaml` with `talos/controlplane.yaml` and `talos/worker.yaml`. Once Stage 0–3 complete automatically over Flux, open **`http://<NODE_IP>:30080`**.

## Structure

- `imager/talos-profile.yaml` & `imager/schematic.yaml` — Talos v1.9.5 ISO, Metal RAW, and Proxmox QCOW2 build profiles & Image Factory schematic (`6138299986fa7b8ca368b0463fb1bbf0625ab9a7e24ec29bb4c13c54b95b2bce`).
- `scripts/build-iso.sh` & `Makefile` — Reproducible Image Factory download & QCOW2 build (`iso`, `metal-raw`, `qcow2`, `all`, `verify`).
- `talos/` — Hardware-agnostic `controlplane.yaml`, `worker.yaml`, and `all-in-one.yaml` (`diskSelector`, `cni: none`, Kube-OVN `extraMounts`, Flux + RBAC `extraManifests`, minimal `<100KB` `inlineManifests`).
- `bootstrap/` — Strict 4-stage Flux Bootstrap DAG (`stage-0-cni` -> `stage-1-csi-git` -> `stage-2-kubevirt` -> `stage-3-ark-core`) with explicit `dependsOn`, `healthChecks`, `ark-tenant-webhook`, and `SystemRelease`-gated static infra.
- `state-template/` — Initial GitOps seed tree (`core/system-release.yaml`, `adapters/storage.yaml`, `plugins/registry.yaml`, `tenants/prod-core/...`).
- `pkg/dagverify/` & `cmd/dagverify/` — YAML, universal Talos template, Bootstrap DAG invariants, and `everystate conform` verification against `BootstrapDAG.tla`.

## Verify

```sh
go test -count=1 -v ./...
go run ./cmd/dagverify
```
