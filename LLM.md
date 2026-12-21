# hanzoai/vm

Hanzo's microVM layer. `hanzo-vm` boots a small Linux guest, runs a command in it, and throws the disk away. Backends: macOS Virtualization.framework; Linux arm64 in-process KVM (`crates/vm-linux`); Linux x86_64 cloud-hypervisor (`crates/vm-ch`). README.md has usage; this file is project memory.

## GPU in microVMs

Policy (owner): native GPU work runs in hanzod's embedded engine only, from the IAM account the device is linked to (hanzoai/node `daemon/src/tasks_worker/native.rs`: typed `engine.load`, `engine.infer`, `engine.train`, `eval.run`). Every other job that wants a GPU runs in a microVM or is refused. This section says what GPU a microVM can be given on each kind of box, what it costs, and the order to build it in.

### What the guest gets today

Nothing. `vm-ch` and `vm-linux` carry no VFIO, no GPU device and no passthrough config. The guest kernels (`kernel/vm_defconfig`, `kernel/vm_defconfig_x86`) have `# CONFIG_DRM is not set`. A GPU in a guest needs a kernel change on top of whatever device work follows.

### Facts measured on the fleet (read-only probes)

dgx (GB10, arm64, kernel 7.0.0-1027-nvidia):

- The GPU is a PCIe function: `000f:01:00.0 [10de:2e12]` behind an NVIDIA root port, BAR0 64 MiB, driver `nvidia` 620.73.04.
- `nvidia-smi -q`: Addressing Mode `ATS`, Virtualization Mode `None`, Host VGPU Mode `N/A`, MIG `N/A`, memory total `N/A` (one pool shared with the CPU, 121 GiB host RAM).
- IOMMU group 20 holds that one function. Group type `DMA` (translated, not identity); the kernel default is passthrough (`CONFIG_IOMMU_DEFAULT_PASSTHROUGH=y`) and the cmdline sets `iommu.passthrough=0`; three `smmu3` instances present.
- Kernel has `VFIO_PCI=m`, `ARM_SMMU_V3_IOMMUFD=y`, `IOMMUFD=m`, `DRM_VIRTIO_GPU=m`. `nvgrace-gpu-vfio-pci` binds five IDs (31c2, 2941, 2348, 2345, 2342); 2e12 is not one of them.
- arm64 `hanzo-vm` uses the in-process `vm-linux` VMM, which has no VFIO. `vm-ch` is wired for x86_64 only (`crates/vm/src/lib.rs`), though cloud-hypervisor itself runs on aarch64.
- QEMU 8.2.2 and libvirglrenderer 1.0.0 are installed. `-device virtio-gpu-pci,help` lists `blob` and `hostmem` and no `venus`; `-device virtio-gpu-gl-pci,help` fails to load its module (`undefined symbol: qemu_egl_display`).

evo (Strix Halo, x86_64, kernel 7.0.0-48-generic):

- iGPU `c6:00.0 [1002:1586]` (gfx1151, Radeon 8060S), audio `c6:00.1 [1002:1640]`, the AMD secure processor (ASP/PSP) `c6:00.2 [1022:17e0]`, a USB controller `c6:00.4` and audio `c6:00.6`; `/dev/kfd` present; no SR-IOV capability file.
- Kernel cmdline has `amd_iommu=off`; `/sys/kernel/iommu_groups` is empty. VFIO cannot be used until the box boots with the IOMMU on.
- `mem_info_vram_total` = 1 GiB, `mem_info_gtt_total` = 122 GiB (`ttm.pages_limit`, `amdgpu.gttsize` raised on the cmdline). The GPU's working memory is host RAM.
- cloud-hypervisor v53.0 `--help` lists `--device ...,iommu=on|off,x_nv_gpudirect_clique,x_exclude_mmap_bars`, `--platform ...,iommufd=on|off`, and no virtio-gpu device.
- QEMU 10.2.1 `virtio-gpu-gl-pci` has `blob`, `hostmem` and `venus` properties and no `drm_native_context` (the property is documented from QEMU 11.0 [18]). libvirglrenderer 1.2.0, Mesa 26.2.4, host Vulkan is RADV 1.4.354 with `VK_KHR_external_memory_fd`. The host side of Venus is in place; DRM native context needs a newer QEMU.

No discrete NVIDIA GPU exists on either box.

Not tested, and why: VFIO on dgx would unbind the only GPU from hanzod's engine, which is serving; VFIO on evo needs a reboot with the IOMMU on, and evo is a production node and the build pool; there is no discrete-GPU box to test the discrete-NVIDIA path. Nothing below about passthrough or Venus was run by us. No overhead figure here was measured by us.

### Mechanisms

| Mechanism | Guest sees | Isolation | Overhead (cited, not ours) | Needs |
|---|---|---|---|---|
| VFIO passthrough, whole GPU | The real PCI device and its native driver | Hardware, through the IOMMU; one guest per GPU | KVM passthrough 98-100% of bare metal on CUDA/OpenCL microbenchmarks, 2014 GPUs and hypervisors [6]; VM training 13% slower on average and 37% at 8 GPUs, from CPU-side preprocessing inside the VM [7] | IOMMU on, whole IOMMU group assigned, host driver unbound, all guest RAM pinned |
| MIG | A GPU slice (inside a passthrough guest, or as a vGPU) | Hardware: separate memory paths, L2, DRAM bandwidth, fault isolation [8] | NVIDIA publishes no overhead figure in the guide | A GPU in the MIG list: A100, A30, H100, H200, B200, GB200, B300, RTX PRO 6000/5000/4500 Blackwell, Thor iGPU [9]; the Spark's GB10 is not supported (NVIDIA staff [10]; `nvidia-smi` here says `N/A`) |
| vGPU, time-sliced or MIG-backed | A virtual GPU | MIG-backed: hardware. Time-sliced: scheduler only | Full-card 16Q profile: 7% slower than bare metal; a half-GPU 8Q run: 57% longer [11] | NVIDIA vGPU software and licence. MIG-backed vGPU for compute exists on every MIG-capable board [29]; the universal form (several sizes per GPU) on the RTX PRO 6000 and 4500 Server Editions, earlier releases 1:1 only [12] |
| Time-slicing (process level) | Shared device | None: "no memory or fault-isolation between replicas" [13] | Equal time share per process | Usable with passthrough guests and vGPU as well as bare metal [13]; never across principals |
| AMD MxGPU / SR-IOV (GIM) | A VF | Hardware VF | Not found | Instinct MI210, MI300X, MI325X, MI35x and Radeon PRO V710 only [14]; not Strix Halo |
| virtio-gpu Venus | A Vulkan device; host runs the calls | Venus runs in an isolated host process [5]; QEMU says enable 3D only for trusted guests [18] | llama.cpp ggml-vulkan on macOS under libkrun: 75-80% of native Metal; Red Hat puts the gap on MoltenVK (Vulkan to Metal), not on forwarding; community runs report 40-50% loss [15]. No Linux RADV or NVIDIA figure found | VMM with blob resources (QEMU, crosvm, libkrun); host Vulkan 1.1 + `VK_KHR_external_memory_fd`; RADV 21.1+ or NVIDIA 570.86+ tested [16]; Vulkan only, no CUDA or ROCm |
| virtio-gpu DRM native context | The host GPU's kernel UAPI, driver-specific (radeonsi, RADV) | No isolation claim in the sources; QEMU says trusted guests only [18] | Collabora: "for the majority of applications it is able to achieve native GPU performance", with slow guest memory mapping; no figures [5][17] | amdgpu: host Linux 6.13+, guest Linux 6.14+, virglrenderer 1.1.0+ (the QEMU series says 1.2.0+), Mesa 25.0.0+, QEMU 11.0+ [17][18]; GL and Vulkan; compute through it is undocumented |
| API remoting (forward typed calls over vsock/virtio) | A client library, no device | Breaks VM isolation by design: host backend is shared and can be crashed by a guest [19] | GGML remoting at 95% of native or better, token generation near native, on an Apple M4 Pro [19] | A host service per API; Red Hat concludes "this API remoting design isn't multitenant safe" [19] |

Firecracker added VFIO passthrough as a developer preview in 1.19.0 (changelog [2]): `--enable-pci`, legacy VFIO container only (no iommufd cdev), all guest RAM allocated, pinned and DMA-mapped when the first device is created (no overcommit, no balloon), no snapshot while a device is attached, MSI-X only, IOMMU mandatory [3]; its maintainers planned cold plug of one GPU first and no GPU snapshot [4]. cloud-hypervisor uses iommufd by default and `--device path=/sys/bus/pci/devices/<bdf>/`; it snapshots and restores VFIO devices only when a variant driver implements migration v2 and treats generic `vfio-pci` as non-migratable [1]. cloud-hypervisor has a flat PCI bus with no root ports, and Ubicloud saw CUDA fail to initialise on that topology with a B200 [20]; the NVIDIA-supported Kata route today is QEMU [20][21]. An open cloud-hypervisor issue reports `nvidia-smi` working in the guest while every CUDA program fails in `cuInit`, because the guest's 64-bit PCI window leaves no free range for the driver's HMM; workarounds are `nvidia_uvm.uvm_disable_hmm=1` in the guest or `--memory hotplug_size=64G` [28]. From cloud-hypervisor v54.0 (experimental) an emulated SMMUv3 (`--device ...,iommu=smmuv3`, with `--platform iommufd=on` and a host kernel with nested SMMUv3 translation) lets a guest take devices that use the IOMMU themselves, naming NVIDIA Grace-Blackwell GPUs; it has no hotplug, snapshot or migration [27].

Passthrough hygiene that holds on every box [3]: the IOMMU is mandatory; every device in the group goes to the same guest; interrupt remapping stays on and `allow_unsafe_interrupts` stays off; a reset does not clear persistent device state (storage contents, firmware, NVRAM), so a GPU is trusted by exactly one principal at a time and is scrubbed before another principal gets it; a reset-based test cannot show that, only a host reboot and a firmware check can.

### Recommendation per box type

**Discrete NVIDIA (datacenter or workstation Blackwell, Hopper, Ampere).**

1. Whole-GPU VFIO, cold plug, in `vm-ch`: one GPU per guest, `iommufd` on, all group functions bound to `vfio-pci`, host `nvidia` driver unbound from that device. Guest RAM is pinned, so no balloon; `snapshot` and `restore` refuse a guest holding a device (no GPU variant driver with migration v2 is known to us). This is the only path with native CUDA in the guest and the one with the smallest overhead. It needs the HMM workaround above until [28] is fixed: boot the guest with `nvidia_uvm.uvm_disable_hmm=1` or a hotplug memory range.
2. MIG inside that guest when the owner wants to split one GPU among workloads of one principal (MIG supports passthrough guests [8]).
3. Per-guest MIG slices for different principals need NVIDIA vGPU with a licence [12][29]. That is a purchase decision for the owner; until then a second principal gets another whole GPU or hanzod's typed engine ops.
4. Time-slicing never crosses principals [13].

**GB10 (dgx).** Give microVMs no GPU device for now.

- MIG is not supported on Spark (NVIDIA staff, [10]) and `nvidia-smi` reports vGPU `None`. The MIG list includes a unified-memory Blackwell iGPU, the Thor [9], so unified memory is not the reason; the GB10 is simply not offered.
- The GPU is one function in its own IOMMU group, so grouping does not rule passthrough out. What stands in the way: the GPU addresses memory through ATS on the SMMU (host-side `nvidia-smi` field), which a guest needs an SMMUv3 for; cloud-hypervisor has an experimental emulated SMMUv3 since v54.0 that names Grace-Blackwell GPUs [27], but the arm64 `hanzo-vm` VMM is `vm-linux`, which has no VFIO, and `vm-ch` is wired for x86_64 only; and giving the only GPU to a guest removes it from hanzod's one-engine-per-GPU. A third-party report says NVIDIA does not support GPU virtualization on DGX Spark and that the firmware maps the GPU 1:1 [23]; no NVIDIA page found says so, and our probe shows a translated group (see facts). We did not test passthrough.
- Path: the guest calls the host's embedded engine over `zap+vsock://`, with the same typed operations as the native lane, authorised in hanzod, never in the guest. No CUDA context exists in a guest. Arbitrary guest CUDA code stays refused on this box.
- If a dedicated GPU guest on a GB10 is wanted, the experiment is cloud-hypervisor 54 or later on aarch64 with `iommu=smmuv3`, in a window when hanzod's engine can stop; it belongs after the discrete-NVIDIA path works.
- Venus is a possible later addition for Vulkan-only engines (NVIDIA 570.86+ is a tested Venus host [16]); Collabora lists open NVIDIA proprietary-driver issues for Venus [5]. Not planned until a Vulkan engine backend is wanted.

**AMD APU (evo, Strix Halo).**

1. Default: the same engine-over-vsock path as GB10. The GPU's memory is host RAM, so there is no copy and no carve-out to defend.
2. A GPU guest, when wanted: whole-iGPU VFIO is reported to work on this APU, with ROCm 7.2 in the guest, but every report we found uses QEMU, Proxmox or Incus, none cloud-hypervisor [24][25][26]. Conditions: pass the ASP/PSP (`1022:17e0`) with the GPU or the guest fails with `PSP tmr init failed` / probe error -22 [24]; passing it disables the host's fTPM and the host loses its display [26]; set a fixed UMA frame buffer size in firmware, because dynamic VRAM is unstable [26]; guest kernel 6.15 or later [26]; after a hard guest crash the GPU can need a host reboot, and AMD's guide has the host rebooted after the first ROCm install (reset bug) [25][26]. The host loses the GPU, so this is a dedicated mode for a box that is not serving inference. Requires `amd_iommu=on` and a reboot; evo boots with `amd_iommu=off` today, so it has zero IOMMU groups.
3. Shareable GPU for guests of one principal (host engine and several guests at once): Venus now (QEMU 10.2.1 has it), DRM native context once a QEMU 11.0 or newer is in place. Both need a VMM with virtio-gpu: cloud-hypervisor does not have one; QEMU, crosvm and libkrun do, and crosvm and libkrun are nearer to a microVM than QEMU. Both give Vulkan and GL, not ROCm. QEMU's own advice is to enable 3D acceleration only for trusted guests [18], so this path is for guests of the same principal as the host's owner, never across principals. SR-IOV does not exist on this part.

### Build order in this repo

1. `vm-ch`: `Configuration::set_passthrough_devices`, taken from host admin policy and a hanzod device grant, never from job input. Refuse when `/sys/kernel/iommu_groups/<n>` is absent, when any group member is not bound to `vfio-pci`, when a second guest wants the same group, and on `snapshot` or `restore` while a device is attached (`pause` is untested with a device and is refused until it is shown to work). Add `iommufd=on` to the platform arguments.
2. Guest kernel configs: `CONFIG_DRM` plus the vendor driver for passthrough guests; `CONFIG_DRM_VIRTIO_GPU` only when a virtio-gpu VMM exists.
3. First test is on a box with a discrete GPU and the IOMMU on: bind, boot a guest, run a CUDA or ROCm kernel (CUDA init fails without the HMM workaround, which is what this step shows), stop the guest, reboot the host, boot a second guest, and check the device's firmware and persistent state.
4. `vm-linux` (arm64) takes VFIO only if a measured need appears for a GPU that is a standard PCIe function; the alternative on arm64 is wiring `vm-ch` for aarch64. Until then arm64 hosts use the engine-over-vsock path.

### Sources

1. cloud-hypervisor VFIO guide: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/vfio.md
2. Firecracker changelog, 1.19.0 "Added support for PCI device passthrough with VFIO", 1.13.0 `--enable-pci`: https://github.com/firecracker-microvm/firecracker/blob/main/CHANGELOG.md
3. Firecracker device passthrough (developer preview): https://github.com/firecracker-microvm/firecracker/blob/main/docs/device-passthrough.md
4. Firecracker GPU and PCIe discussion (cold plug first, no GPU snapshot): https://github.com/firecracker-microvm/firecracker/discussions/4845
5. Collabora, state of GFX virtualization using virglrenderer: https://www.collabora.com/news-and-blog/blog/2025/01/15/the-state-of-gfx-virtualization-using-virglrenderer/
6. Walters et al., GPU passthrough performance (KVM, Xen, ESXi, LXC), IEEE Cloud 2014: https://citeseerx.ist.psu.edu/document?repid=rep1&type=pdf&doi=b80e8e0856bf066443a78a76744ce787507073c5
7. Virtualized GPU training overhead on VMs (13% on average, 37% at 8 GPUs, image segmentation; CPU-side preprocessing): arXiv 2508.03676, https://arxiv.org/abs/2508.03676 ; summarised in https://packet.ai/blog/bare-metal-gpu-server-vs-virtualized-gpu-cloud
8. NVIDIA MIG user guide, introduction: https://docs.nvidia.com/datacenter/tesla/mig-user-guide/introduction.html
9. NVIDIA MIG supported GPUs: https://docs.nvidia.com/datacenter/tesla/mig-user-guide/supported-gpus.html
10. NVIDIA developer forum, "MIG / vGPU support? - DGX Spark / GB10" (NVIDIA staff: "MIG isn't supported on Spark."): https://forums.developer.nvidia.com/t/mig-vgpu-support/347828
11. Michael, Performance Characteristics of Virtualized GPUs for Deep Learning, Indiana University: https://scholarworks.iu.edu/iuswrrest/api/core/bitstreams/ff27c93c-adf8-413f-9688-b46a35271d90/content
12. NVIDIA vGPU deployment FAQ (universal MIG-backed vGPU on RTX PRO 6000 and 4500 Blackwell Server Editions; earlier releases 1:1 only): https://docs.nvidia.com/vgpu/support/faq/deployment ; licence and KVM details are from a reseller blog, https://eurokommerz.at/blog/nvidia-vgpu-supported-hypervisors-by-gpu/ , and must be checked against NVIDIA's validated-platforms page.
13. NVIDIA GPU Operator, GPU sharing: https://docs.nvidia.com/datacenter/cloud-native/gpu-operator/latest/gpu-sharing.html
14. AMD Instinct Virtualization Driver (GIM): https://instinct.docs.amd.com/projects/virt-drv/en/latest/userguides/Getting_started_with_MxGPU.html ; ROCm release notes https://rocm.docs.amd.com/en/docs-10.1.0/about/release-notes.html
15. Red Hat, how we improved AI inference on macOS Podman containers (Venus, 75-80%): https://developers.redhat.com/articles/2025/06/05/how-we-improved-ai-inference-macos-podman-containers ; community 40-50% loss: https://github.com/ggml-org/llama.cpp/discussions/12985
16. Mesa Venus: https://docs.mesa3d.org/drivers/venus.html
17. QEMU DRM native context patchset v6 cover letter (host and guest parts per driver; Freedreno, i915 and AMDGPU): https://lore.kernel.org/all/20250126201121.470990-1-dmitry.osipenko@collabora.com/T/
18. QEMU virtio-gpu documentation (native context requirements; "only ever enable 3D acceleration with trusted guests"): https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html ; QEMU patchset v16: http://www.mail-archive.com/qemu-devel@nongnu.org/msg1153159.html
19. Red Hat, reach native speed with macOS llama.cpp container inference (API remoting): https://developers.redhat.com/articles/2025/09/18/reach-native-speed-macos-llamacpp-container-inference
20. Kata Containers issue 13992, runtime-rs with cloud-hypervisor and NVIDIA GPU passthrough: https://github.com/kata-containers/kata-containers/issues/13992
21. Kata Containers NVIDIA GPU passthrough with QEMU: https://github.com/kata-containers/kata-containers/blob/main/docs/use-cases/NVIDIA-GPU-passthrough-and-Kata-QEMU.md ; NVIDIA GPU Operator with Kata: https://docs.nvidia.com/datacenter/cloud-native/gpu-operator/latest/deploy-kata-containers.html
22. cloud-hypervisor issue 8926, user-facing interface for SMMUv3 (closed): https://github.com/cloud-hypervisor/cloud-hypervisor/issues/8926
23. Enverge, bare metal vs VM vs container on DGX Spark (third party): https://enverge.ai/blog/bare-metal-vs-vm-vs-container-dgx-spark
24. Otama, EVO-X2 VFIO passthrough gotchas: https://blog.otama-playground.com/en/posts/20260510/202605101200
25. AMD, GPU passthrough on Proxmox VE with Ryzen AI Max: https://www.amd.com/en/developer/resources/technical-articles/2026/gpu-passthrough-on-proxmox-ve.html (read second-hand through a search summary; its page did not load for us)
26. Strix Halo passthrough gist: https://gist.github.com/oetiker/e0cfa30181e3d5609f8a756c44a05231
27. cloud-hypervisor v54.0 release notes, emulated ARM SMMUv3 (experimental): https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/v54.0
28. cloud-hypervisor issue 9269, CUDA fails in guests with a passed-through NVIDIA GPU (open): https://github.com/cloud-hypervisor/cloud-hypervisor/issues/9269
29. NVIDIA AI Enterprise, vGPU for Compute overview (MIG-backed vGPUs on MIG-capable boards): https://docs.nvidia.com/ai-enterprise/release-8/latest/infra-software/vgpu/overview.html
