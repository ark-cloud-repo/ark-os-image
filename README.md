# ark-os-image

Immutable Talos Linux v1.9.5 OS image profiles, MachineConfig templates, Sylva-style strict dependency Bootstrap DAG, initial `state-template` GitOps seed tree, and formal `everystate conform` verification for Ark Private Cloud OS.

## Structure

- `imager/talos-profile.yaml` — Talos v1.9.5 ISO, Metal RAW, and Proxmox QCOW2 build profiles with IOMMU/hugepages kernel args, system extensions, and OVS/KVM/VFIO/NBD kernel modules.
- `scripts/build-iso.sh` & `Makefile` — Reproducible `ghcr.io/siderolabs/imager` build targets (`iso`, `metal-raw`, `qcow2`, `verify`).
- `talos/` — `controlplane.yaml`, `worker.yaml`, and `all-in-one.yaml` MachineConfig templates (`cni: none`, Kube-OVN `extraMounts`, node role labels, A/B slot preservation, minimal `<100KB` `inlineManifests`).
- `bootstrap/` — Strict 4-stage Flux Bootstrap DAG (`stage-0-cni` -> `stage-1-csi-git` -> `stage-2-kubevirt` -> `stage-3-ark-core`) with explicit `dependsOn`, `healthChecks`, `ark-tenant-webhook` path-scoped Receiver, and `SystemRelease`-gated static infra.
- `state-template/` — Initial GitOps seed tree (`core/system-release.yaml`, `adapters/storage.yaml`, `plugins/registry.yaml`, `tenants/prod-core/...`).
- `pkg/dagverify/` & `cmd/dagverify/` — YAML, Talos budget, Bootstrap DAG invariant checks, and `everystate conform` verification against `BootstrapDAG.tla`.

## Verify

```sh
go test -count=1 -v ./...
go run ./cmd/dagverify
```
